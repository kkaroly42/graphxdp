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
#include <bpf/btf.h>

static void canon_append(char *buf, size_t n, const char *s)
{
    size_t l = strlen(buf);
    if (l + strlen(s) + 1 < n) strcpy(buf + l, s);
}

static const struct btf_type *skip_mods(const struct btf *btf, __u32 id, __u32 *out_id)
{
    const struct btf_type *t = btf__type_by_id(btf, id);
    while (t && (btf_is_typedef(t) || btf_is_mod(t))) {
        id = t->type;
        t = btf__type_by_id(btf, id);
    }
    if (out_id) *out_id = id;
    return t;
}

static int canon_struct(const struct btf *btf, __u32 id, char *buf, size_t n, int depth)
{
    __u32 rid;
    const struct btf_type *t = skip_mods(btf, id, &rid);
    if (!t || !btf_is_struct(t) || depth > 4) return -1;
    const struct btf_member *m = btf_members(t);
    for (int i = 0; i < btf_vlen(t); i++, m++) {
        __u32 mid;
        const struct btf_type *mt = skip_mods(btf, m->type, &mid);
        char item[128];
        snprintf(item, sizeof(item), "%s%s:%lld", i ? ";" : "", btf__name_by_offset(btf, m->name_off),
                 (long long)btf__resolve_size(btf, m->type));
        canon_append(buf, n, item);
        if (mt && btf_is_struct(mt)) {
            canon_append(buf, n, "{");
            if (canon_struct(btf, mid, buf, n, depth + 1) < 0) return -1;
            canon_append(buf, n, "}");
        }
    }
    return 0;
}

static int canon_pkt_metadata(const struct btf *btf, char *buf, size_t n)
{
    __s32 id = btf__find_by_name_kind(btf, "pkt_metadata", BTF_KIND_STRUCT);
    if (id < 0) return -1;
    buf[0] = 0;
    return canon_struct(btf, id, buf, n, 0);
}

static int check_abi(struct bpf_object *obj, int target_fd)
{
    char stage[2048], disp[2048];
    const struct btf *sbtf = bpf_object__btf(obj);
    if (!sbtf || canon_pkt_metadata(sbtf, stage, sizeof(stage)) < 0) {
        fprintf(stderr, "ABI: stage object has no struct pkt_metadata in BTF\n");
        return -1;
    }
    struct bpf_prog_info info = {};
    __u32 len = sizeof(info);
    if (bpf_prog_get_info_by_fd(target_fd, &info, &len) || !info.btf_id) {
        fprintf(stderr, "ABI: cannot read dispatcher BTF id\n");
        return -1;
    }
    struct btf *dbtf = btf__load_from_kernel_by_id(info.btf_id);
    if (!dbtf) {
        fprintf(stderr, "ABI: cannot load dispatcher BTF %u\n", info.btf_id);
        return -1;
    }
    int rc = canon_pkt_metadata(dbtf, disp, sizeof(disp));
    btf__free(dbtf);
    if (rc < 0) {
        fprintf(stderr, "ABI: dispatcher has no struct pkt_metadata in BTF\n");
        return -1;
    }
    if (strcmp(stage, disp) != 0) {
        fprintf(stderr, "ABI MISMATCH: struct pkt_metadata differs between stage and dispatcher\n"
                        "  dispatcher: %s\n  stage:      %s\n"
                        "  (recompile the stage against the dispatcher's gxdp_meta.h)\n", disp, stage);
        return 1;
    }
    printf("ABI ok: pkt_metadata %s\n", disp);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 5 && argc != 6) {
        fprintf(stderr, "Usage: %s <ext_obj> <target_prog_id> <target_func> <pin_path> [map_dir]\n", argv[0]);
        fprintf(stderr, "  map_dir: directory this stage's maps are pinned into (default: dirname(pin_path)).\n");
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
                fprintf(stderr, "Failed to reuse pinned map %s at %s (incompatible?): %s\n",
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

    if (!getenv("GXDP_SKIP_ABI_CHECK")) {
        int rc = check_abi(obj, target_fd);
        if (rc == 1) { bpf_object__close(obj); return 3; }
        if (rc < 0) fprintf(stderr, "ABI: check skipped (see above)\n");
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
        if (existing_fd >= 0) { close(existing_fd); continue; }
        int map_fd = bpf_map__fd(map);
        if (map_fd >= 0) {
            err = bpf_obj_pin(map_fd, map_pin_path);
            if (err && errno != EEXIST)
                fprintf(stderr, "Warning: Failed to pin map %s to %s: %s\n", map_name, map_pin_path, strerror(errno));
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
