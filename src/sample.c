#include <stdio.h>
#include <stdlib.h>
#include "libcdsm.h"

extern char** generate_ips(const char *, int, int *);

int main(int argc, char *argv[]) {
    if (argc != 3) {
        printf("Usage: %s <cidr> <port>\n", argv[0]);
        return 1;
    }

    const char *cidr = argv[1];
    int port = atoi(argv[2]);

    int count;
    char** open_ips = generate_ips(cidr, port, &count);

    printf("IPs ouvertes sur le port %d :\n", port);
    for (int i = 0; i < count; i++) {
        printf("%s\n", open_ips[i]);
        free(open_ips[i]); // Libérer chaque chaîne
    }

    free(open_ips); // Libérer le tableau

    return 0;
}


