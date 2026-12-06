// SPDX-License-Identifier: Apache-2.0
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <libgen.h>
#include <sys/stat.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

int main(int argc, char **argv) {
    if (argc != 5 && argc != 6) {
        fprintf(stderr, "Usage: %s <ext_obj> <target_prog_id> <target_func> <pin_path> [map_dir]\n", argv[0]);
        fprintf(stderr, "  map_dir: directory this stage's maps are pinned into (default: dirname(pin_path)).\n");
        fprintf(stderr, "  Give each NF INSTANCE its own map_dir (e.g. <pindir>/<instance>) so two stages\n");
        fprintf(stderr, "  that declare same-named P4 tables (p4c names maps per table, e.g. pipe_t) do not\n");
        fprintf(stderr, "  silently share one map or refuse to attach.\n");
        return 1;
    }

    const char *obj_file = argv[1];
    int target_prog_id = atoi(argv[2]);
    const char *target_func = argv[3];
    const char *pin_path = argv[4];

    char pin_path_copy[512];
    snprintf(pin_path_copy, sizeof(pin_path_copy), "%s", pin_path);
    const char *map_dir = (argc == 6) ? argv[5] : dirname(pin_path_copy);

    {
        char tmp[512]; snprintf(tmp, sizeof(tmp), "%s", map_dir);
        for (char *p = tmp + 1; *p; p++) {
            if (*p == '/') { *p = 0; if (mkdir(tmp, 0700) != 0 && errno != EEXIST) { fprintf(stderr, "Failed to create %s: %s\n", tmp, strerror(errno)); return 1; } *p = '/'; }
        }
        if (mkdir(tmp, 0700) != 0 && errno != EEXIST) {
            fprintf(stderr, "Failed to create map_dir %s: %s\n", map_dir, strerror(errno));
            return 1;
        }
    }

    struct bpf_object *obj;
    struct bpf_program *prog;
    int prog_fd, err;

    obj = bpf_object__open(obj_file);
    if (!obj) {
        fprintf(stderr, "Failed to open %s: %s\n", obj_file, strerror(errno));
        return 1;
    }

    struct bpf_map *map;
    bpf_object__for_each_map(map, obj) {
        const char *map_name = bpf_map__name(map);
        char map_pin_path[512];
        snprintf(map_pin_path, sizeof(map_pin_path), "%s/%s", map_dir, map_name);

        int fd = bpf_obj_get(map_pin_path);
        if (fd >= 0) {
            int rerr = bpf_map__reuse_fd(map, fd);
            if (rerr) {

                fprintf(stderr,
                        "Failed to reuse pinned map %s at %s (incompatible?): %s\n",
                        map_name, map_pin_path, strerror(-rerr));
                close(fd);
                bpf_object__close(obj);
                return 1;
            }
            close(fd);
        }
    }

    prog = bpf_object__next_program(obj, NULL);
    if (!prog) {
        fprintf(stderr, "No program found in %s\n", obj_file);
        bpf_object__close(obj);
        return 1;
    }

    bpf_program__set_type(prog, BPF_PROG_TYPE_EXT);

    int target_fd = bpf_prog_get_fd_by_id(target_prog_id);
    if (target_fd < 0) {
        fprintf(stderr, "Failed to get fd for prog %d: %s\n", target_prog_id, strerror(errno));
        bpf_object__close(obj);
        return 1;
    }

    err = bpf_program__set_attach_target(prog, target_fd, target_func);
    if (err) {
        fprintf(stderr, "Failed to set attach target: %s\n", strerror(-err));
        bpf_object__close(obj);
        return 1;
    }

    err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "Failed to load program: %s\n", strerror(-err));
        bpf_object__close(obj);
        return 1;
    }

    prog_fd = bpf_program__fd(prog);
    if (prog_fd < 0) {
        fprintf(stderr, "Failed to get program fd\n");
        bpf_object__close(obj);
        return 1;
    }

    err = bpf_obj_pin(prog_fd, pin_path);
    if (err) {
        fprintf(stderr, "Failed to pin program to %s: %s\n", pin_path, strerror(errno));
        bpf_object__close(obj);
        return 1;
    }

    bpf_object__for_each_map(map, obj) {
        const char *map_name = bpf_map__name(map);
        char map_pin_path[512];
        snprintf(map_pin_path, sizeof(map_pin_path), "%s/%s", map_dir, map_name);

        int existing_fd = bpf_obj_get(map_pin_path);
        if (existing_fd >= 0) {
            close(existing_fd);
            continue;
        }

        int map_fd = bpf_map__fd(map);
        if (map_fd >= 0) {
            err = bpf_obj_pin(map_fd, map_pin_path);
            if (err && errno != EEXIST) {
                fprintf(stderr, "Warning: Failed to pin map %s to %s: %s\n",
                        map_name, map_pin_path, strerror(errno));
            }
        }
    }

    struct bpf_link *link = bpf_program__attach(prog);
    if (!link) {
        fprintf(stderr, "Failed to attach program: %s\n", strerror(errno));
        bpf_object__close(obj);
        return 1;
    }

    char link_pin_path[512];
    snprintf(link_pin_path, sizeof(link_pin_path), "%s_link", pin_path);

    err = bpf_link__pin(link, link_pin_path);
    if (err) {
        fprintf(stderr, "Failed to pin link to %s: %s\n", link_pin_path, strerror(-err));
        bpf_link__destroy(link);
        bpf_object__close(obj);
        return 1;
    }

    printf("Successfully attached and pinned to %s (link: %s)\n", pin_path, link_pin_path);

    return 0;
}
