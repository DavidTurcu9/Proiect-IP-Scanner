#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <time.h>
#include <pthread.h>
#include <ncurses.h>
#include <stdarg.h>
#include "project_functions.h"

pthread_mutex_t ui_mutex = PTHREAD_MUTEX_INITIALIZER;

int ip_str_to_u32(char* ip_str, uint32_t* ip_u32) {
    if (!ip_str || !ip_u32) {
        return 0;
    }

    int octet = 0;
    int octet_count = 0;
    uint32_t result = 0;

    while (*ip_str) {
        if (!isdigit((unsigned char)*ip_str)) {
            return 0;
        }
        octet = 0;
        while (*ip_str && isdigit((unsigned char)*ip_str)) {
            octet = octet * 10 + (*ip_str - '0');
            if (octet > 255) {
                return 0;
            }
            ip_str++;
        }

        result = (result << 8) | octet;
        octet_count++;
        if (*ip_str == '.') {
            ip_str++;
            if (!*ip_str) {
                return 0;
            }
        }
    }
    if (octet_count != 4) {
        return 0;
    }
    *ip_u32 = result;
    return 1;
}

int ip_uint32_to_str(uint32_t ip_u32, char* ip_str) {
    if (!ip_str) {
        return 0;
    }
    unsigned int a = (ip_u32 >> 24) & 0xFF;
    unsigned int b = (ip_u32 >> 16) & 0xFF;
    unsigned int c = (ip_u32 >> 8) & 0xFF;
    unsigned int d = ip_u32 & 0xFF;
    snprintf(ip_str, 16, "%d.%d.%d.%d", a, b, c, d);
    return 1;
}

int parse_ports(char* ports_str, int** ports) {
    int* ports_arr = NULL;
    ports_arr = malloc(sizeof(int) * 1000);
    if (ports_arr == NULL) {
        perror("malloc");
        exit(EXIT_FAILURE);
    }
    int cap = 1000, cnt = 0;
    char* tmp = strdup(ports_str);
    if (tmp == NULL) {
        free(ports_arr);
        exit(EXIT_FAILURE);
    }

    char* token = strtok(tmp, ",");
    while (token) {
        char* dash = strchr(token, '-');
        if (dash) { // daca tokenul contine '-' adica este lista de porturi
            *dash = '\0';
            int start = atoi(token);
            int end = atoi(dash + 1);
            if (start <= 0) {
                start = 1;
            }
            if (end > 65535) {
                end = 65535;
            }
            for (int j = start; j <= end; j++) {
                if (cnt >= cap) {
                    cap *= 2;
                    ports_arr = (int*)realloc(ports_arr, sizeof(int) * cap);
                    if (ports_arr == NULL) {
                        free(ports_arr);
                        perror("realloc");
                        exit(EXIT_FAILURE);
                    }
                }
                ports_arr[cnt++] = j;
            }
        } else {
            int p = atoi(token);
            if (p > 0 && p <= 65535) {
                if (cnt >= cap) {
                    cap *= 2;
                    ports_arr = (int*)realloc(ports_arr, sizeof(int) * cap);
                    if (ports_arr == NULL) {
                        free(ports_arr);
                        perror("realloc");
                        exit(EXIT_FAILURE);
                    }
                }
                ports_arr[cnt++] = p;
            }
        }
        token = strtok(NULL, ",");
    }
    *ports = ports_arr;
    free(tmp);
    return cnt;
}

int verify_if_ip_is_active(char ip[]) {
    int is_active = 0;

    pid_t pid = fork();

    if (pid < 0) {
        perror("fork");
        return 1;
    }

    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        dup2(devnull, STDOUT_FILENO);
        dup2(devnull, STDERR_FILENO);
        if (devnull < 0) {
            perror("open");
            exit(EXIT_FAILURE);
        }
        dup2(devnull, STDOUT_FILENO);
        dup2(devnull, STDERR_FILENO);
        close(devnull);

        // Proces copil — execută ping
        execlp("ping", "ping", "-c", "1", "-W", "1", ip, NULL);

        // Dacă exec ajunge aici, a eșuat
        perror("execlp");
        exit(1);
    } else {
        // Proces părinte — așteaptă copilul
        int status;
        if (waitpid(pid, &status, 0) < 0) {
            perror("waitpid");
            return 0;
        }
        

        if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
            is_active = 1;
        }
    }

    return is_active;
}

int get_mac_from_arp(const char *ip, char *mac_out) {
    FILE *fp = fopen("/proc/net/arp", "r");
    if (!fp) return 0;

    char line[256];
    if (fgets(line, sizeof(line), fp) == NULL) { // skip header
        fclose(fp);
        return 0;
    } 


    while (fgets(line, sizeof(line), fp)) {
        char ip_addr[64], hw_type[8], flags[8], mac[32], mask[32], device[32];

        if (sscanf(line, "%63s %7s %7s %31s %31s %31s",
                   ip_addr, hw_type, flags, mac, mask, device) == 6) {
            if (strcmp(ip, ip_addr) == 0) {
                strcpy(mac_out, mac);
                fclose(fp);
                return 1;
            }
        }
    }

    fclose(fp);
    return 0;
}

int scan_port(const char *ip, int port) {
    int sock;
    struct sockaddr_in addr;

    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0)
        return 0;

    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) <= 0) {
        close(sock);
        return 0;
    }
    

    // Asta face connect sa dea rezultat mai repede
    struct timeval timeout;
    timeout.tv_sec = 0;
    timeout.tv_usec = 200000; // 200 ms
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    int result = connect(sock, (struct sockaddr *)&addr, sizeof(addr));

    close(sock);

    return (result == 0);
}

void check_all_ports_for_ip(char* ip, int* ports, int nr_ports, char* ports_buf, size_t buf_size) {
    for (int i = 0; i < nr_ports; i++) {
        char tmp[64] = {0};
        if (scan_port(ip, ports[i])) {
            snprintf(tmp, sizeof(tmp), "    -> Port %d DESCHIS\n", ports[i]);
        } else {
            snprintf(tmp, sizeof(tmp), "    -> Port %d INCHIS\n", ports[i]);
        }
        strncat(ports_buf, tmp, buf_size - strlen(ports_buf) - 1);
    }
}

void check_all_ports_for_ip_noprint(char* ip, int* ports, int nr_ports, char* ports_buf, size_t buf_size) {
    for (int i = 0; i < nr_ports; i++) {
        char tmp[64] = {0};
        if (scan_port(ip, ports[i])) {
            snprintf(tmp, sizeof(tmp), "    -> Port %d DESCHIS\n", ports[i]);
            strncat(ports_buf, tmp, buf_size - strlen(ports_buf) - 1);
        }
    }
}


void check_active_ips_and_scan_ports_serial(uint32_t start_ip, uint32_t end_ip, int* ports, int nr_ports) {
    char current_ip[16];
    for (uint32_t i = start_ip; i <= end_ip; i++) {
        ip_uint32_to_str(i, current_ip);
        if (verify_if_ip_is_active(current_ip)) {
            char mac[32];
            if (!get_mac_from_arp(current_ip, mac)) {
                strcpy(mac, "MAC UNABLE TO BE READ");
            }
            char ports_buf[2048] = {0};
            check_all_ports_for_ip(current_ip, ports, nr_ports, ports_buf, sizeof(ports_buf));
            //check_all_ports_for_ip_noprint(current_ip, ports, nr_ports, ports_buf, sizeof(ports_buf));
            char final_buf[4096];
            snprintf(final_buf, sizeof(final_buf), "IP-ul %s este ACTIV, MAC: %s\n%s",current_ip, mac, ports_buf);
            ui_print("%s", final_buf);
        } else {
            ui_print("IP-ul %s NU este activ.\n", current_ip);
        }
    }
}


typedef struct {
    uint32_t start_ip;
    uint32_t end_ip;
    int* ports;
    int nr_ports;
} thread_args_t;

void* thread_func(void* arg) {
    thread_args_t* args = (thread_args_t *) arg;

    char current_ip[16];
    for (uint32_t i = args->start_ip; i <= args->end_ip; i++) {
        ip_uint32_to_str(i, current_ip);
        if (verify_if_ip_is_active(current_ip)) {
            char mac[32];
            if (!get_mac_from_arp(current_ip, mac)) {
                strcpy(mac, "MAC UNABLE TO BE READ");
            }
            char ports_buf[2048] = {0};
            check_all_ports_for_ip(current_ip, args->ports, args->nr_ports, ports_buf, sizeof(ports_buf));
            //check_all_ports_for_ip_noprint(current_ip, args->ports, args->nr_ports, ports_buf, sizeof(ports_buf));
            char final_buf[4096];
            snprintf(final_buf, sizeof(final_buf), "IP-ul %s este ACTIV, MAC: %s\n%s",current_ip, mac, ports_buf);
            ui_print("%s", final_buf);
        } else {
            ui_print("IP-ul %s NU este activ.\n", current_ip);
        }
    }

    return NULL;
}

void check_active_ips_and_scan_ports_parallel(uint32_t start_ip, uint32_t end_ip, int* ports, int nr_ports, int nr_threads) {
    if (nr_threads < 1) {
        nr_threads = 1;
    }

    uint32_t total_ips = end_ip - start_ip + 1;
    if (nr_threads > total_ips) {
        nr_threads = total_ips;
    }

    pthread_t* threads = (pthread_t *)malloc(sizeof(pthread_t) * nr_threads);
    if (threads == NULL) {
        perror("malloc");
        exit(EXIT_FAILURE);
    }
    thread_args_t* thread_args = (thread_args_t *)malloc(sizeof(thread_args_t) * nr_threads);
    if (thread_args == NULL) {
        perror("malloc");
        exit(EXIT_FAILURE);
    }

    // create the arguments and threads(split thread workload)
    uint32_t base = total_ips / nr_threads;
    uint32_t rem = total_ips % nr_threads;
    uint32_t current_start = start_ip;
    uint32_t nr_ips_curr_thr = 0;
    for (int t = 0; t < nr_threads; t++) {
        if (t < rem) {
            nr_ips_curr_thr = base + 1;
        } else {
            nr_ips_curr_thr = base;
        }
        thread_args[t].start_ip = current_start;
        thread_args[t].end_ip = current_start + nr_ips_curr_thr - 1;
        thread_args[t].ports = ports;
        thread_args[t].nr_ports = nr_ports;

        if (pthread_create(&threads[t], NULL, thread_func, &thread_args[t]) != 0) {
            perror("pthread_create");
            exit(EXIT_FAILURE);
        }
        

        current_start += nr_ips_curr_thr;
    }

    for (int i = 0; i < nr_threads; i++) {
        if (pthread_join(threads[i], NULL) != 0) {
            perror("pthread_join");
            exit(EXIT_FAILURE);
        }

    }
    free(threads);
    free(thread_args);
}


// UI functions

void init_ui() {
    initscr();
    cbreak();
    noecho();
    curs_set(0);

    scrollok(stdscr, TRUE);
    idlok(stdscr, TRUE);

    clear();
    mvprintw(0, 0, "Multithread IP Scanner (ncurses)");
    mvprintw(1, 0, "--------------------------------\n");
    refresh();
}


void cleanup_ui() {
    endwin();
}

void ui_print(const char *fmt, ...) {
    pthread_mutex_lock(&ui_mutex);

    va_list args;
    va_start(args, fmt);
    vw_printw(stdscr, fmt, args);
    va_end(args);

    refresh();

    pthread_mutex_unlock(&ui_mutex);
}