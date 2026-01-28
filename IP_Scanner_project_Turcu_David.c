// Proiect IP Scanner SO2 Turcu David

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
#include "project_functions.h"

int main(int argc, char* argv[]) {
    if (argc < 5) {
        fprintf(stderr, "Usage: %s <start_ip> <end_ip> <ports> <threads>\n", argv[0]);
        fprintf(stderr, "Example: %s 192.168.1.1 192.168.1.254 22,80,443,8000-8010 50\n", argv[0]);
        return 1;
    }

    init_ui();

    char* start_ip_str = argv[1];
    char* end_ip_str = argv[2];
    char* ports_str = argv[3];
    int nr_threads = atoi(argv[4]);

    // convert start ip and end ip from string to uint32_t
    uint32_t start_ip, end_ip;
    if (!ip_str_to_u32(start_ip_str, &start_ip) || !ip_str_to_u32(end_ip_str, &end_ip) || start_ip == 0 || end_ip == 0) {
        fprintf(stderr, "Invalid IP address.\n");
        exit(EXIT_FAILURE);
    }
    if (start_ip > end_ip) {
        fprintf(stderr, "IP address is greater than IP address.\n");
        exit(EXIT_FAILURE);
    }

    int* ports = NULL;
    int nr_ports = 0;
    nr_ports = parse_ports(ports_str, &ports);

    ui_print("Starting scan...\n\n");

    //check_active_ips_and_scan_ports_serial(start_ip, end_ip, ports, nr_ports);

    check_active_ips_and_scan_ports_parallel(start_ip, end_ip, ports, nr_ports, nr_threads);

    ui_print("\nScan finished. Press any key...\n");
    getch();
    cleanup_ui();

    free(ports);

    return 0;
}