#ifndef PROIECT_FUNCTII
#define PROIECT_FUNCTII

extern pthread_mutex_t ui_mutex;

int ip_str_to_u32(char* ip_str, uint32_t* ip_u32);
int ip_uint32_to_str(uint32_t ip_u32, char* ip_str);
int parse_ports(char* ports_str, int** ports);
int verify_if_ip_is_active(char ip[]);
int get_mac_from_arp(const char *ip, char *mac_out);
int scan_port(const char *ip, int port);
void check_all_ports_for_ip(char* ip, int* ports, int nr_ports, char* ports_buf, size_t buf_size);
void check_all_ports_for_ip_noprint(char* ip, int* ports, int nr_ports, char* ports_buf, size_t buf_size);
void check_active_ips_and_scan_ports_serial(uint32_t start_ip, uint32_t end_ip, int* ports, int nr_ports);
void check_active_ips_and_scan_ports_parallel(uint32_t start_ip, uint32_t end_ip, int* ports, int nr_ports, int nr_threads);

void init_ui();
void cleanup_ui();
void ui_print(const char *fmt, ...);

#endif