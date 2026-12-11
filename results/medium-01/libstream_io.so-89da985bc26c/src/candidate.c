#include <stdio.h>
#include <stdint.h>
#include <sys/types.h>

extern FILE *fopen64(const char *, const char *);
extern int fseeko64(FILE *, off_t, int);
extern off_t ftello64(FILE *);

typedef uint64_t ZPOS64_T;
typedef void *(*open_file_func)(void *, const char *, int);
typedef void *(*open64_file_func)(void *, const void *, int);
typedef unsigned long (*read_file_func)(void *, void *, void *, unsigned long);
typedef unsigned long (*write_file_func)(void *, void *, const void *, unsigned long);
typedef long (*tell_file_func)(void *, void *);
typedef ZPOS64_T (*tell64_file_func)(void *, void *);
typedef long (*seek_file_func)(void *, void *, unsigned long, int);
typedef long (*seek64_file_func)(void *, void *, ZPOS64_T, int);
typedef int (*close_file_func)(void *, void *);
typedef int (*testerror_file_func)(void *, void *);

typedef struct zlib_filefunc_def_s {
    open_file_func zopen_file;
    read_file_func zread_file;
    write_file_func zwrite_file;
    tell_file_func ztell_file;
    seek_file_func zseek_file;
    close_file_func zclose_file;
    testerror_file_func zerror_file;
    void *opaque;
} zlib_filefunc_def;

typedef struct zlib_filefunc64_def_s {
    open64_file_func zopen64_file;
    read_file_func zread_file;
    write_file_func zwrite_file;
    tell64_file_func ztell64_file;
    seek64_file_func zseek64_file;
    close_file_func zclose_file;
    testerror_file_func zerror_file;
    void *opaque;
} zlib_filefunc64_def;

typedef struct zlib_filefunc64_32_def_s {
    zlib_filefunc64_def zfile_func64;
    open_file_func zopen32_file;
    tell_file_func ztell32_file;
    seek_file_func zseek32_file;
} zlib_filefunc64_32_def;

__attribute__((visibility("hidden"))) int sub_1180(void *opaque, void *stream);
__attribute__((visibility("hidden"))) int sub_1190(void *opaque, void *stream);
__attribute__((visibility("hidden"))) long sub_11a0(void *opaque, void *stream, unsigned long offset, int origin);
__attribute__((visibility("hidden"))) long sub_11d0(void *opaque, void *stream);
__attribute__((visibility("hidden"))) unsigned long sub_11e0(void *opaque, void *stream, const void *buf, unsigned long size);
__attribute__((visibility("hidden"))) unsigned long sub_1200(void *opaque, void *stream, void *buf, unsigned long size);
__attribute__((visibility("hidden"))) void *sub_1220(void *opaque, const char *filename, int mode);
__attribute__((visibility("hidden"))) long sub_1270(void *opaque, void *stream, ZPOS64_T offset, int origin);
__attribute__((visibility("hidden"))) ZPOS64_T sub_12a0(void *opaque, void *stream);
__attribute__((visibility("hidden"))) void *sub_12b0(void *opaque, const void *filename, int mode);

void *call_zopen64(const zlib_filefunc64_32_def *funcs, const void *filename, int mode);
long call_zseek64(const zlib_filefunc64_32_def *funcs, void *stream, ZPOS64_T offset, int origin);
ZPOS64_T call_ztell64(const zlib_filefunc64_32_def *funcs, void *stream);
void fill_zlib_filefunc64_32_def_from_filefunc32(zlib_filefunc64_32_def *dest, const zlib_filefunc_def *src);
void fill_fopen_filefunc(zlib_filefunc_def *funcs);
void fill_fopen64_filefunc(zlib_filefunc64_def *funcs);

int sub_1180(void *opaque, void *stream)
{
    return ferror(stream);
}

int sub_1190(void *opaque, void *stream)
{
    return fclose(stream);
}

long sub_11a0(void *opaque, void *stream, unsigned long offset, int origin)
{
    if ((unsigned int)origin > 2)
        return -1L;
    return fseek(stream, (long)offset, origin) ? -1L : 0L;
}

long sub_11d0(void *opaque, void *stream)
{
    return ftell(stream);
}

unsigned long sub_11e0(void *opaque, void *stream, const void *buf, unsigned long size)
{
    return fwrite(buf, 1, size, stream);
}

unsigned long sub_1200(void *opaque, void *stream, void *buf, unsigned long size)
{
    return fread(buf, 1, size, stream);
}

void *sub_1220(void *opaque, const char *filename, int mode)
{
    const char *open_mode = NULL;
    FILE *stream = NULL;

    if ((mode & 3) == 1)
        open_mode = "rb";
    else if (mode & 4)
        open_mode = "r+b";
    else if (mode & 8)
        open_mode = "wb";

    if (filename != NULL && open_mode != NULL)
        stream = fopen(filename, open_mode);
    return stream;
}

long sub_1270(void *opaque, void *stream, ZPOS64_T offset, int origin)
{
    if ((unsigned int)origin > 2)
        return -1L;
    return fseeko64(stream, (off_t)offset, origin) ? -1L : 0L;
}

ZPOS64_T sub_12a0(void *opaque, void *stream)
{
    return (ZPOS64_T)ftello64(stream);
}

__attribute__((visibility("hidden"))) void *sub_12b0(void *opaque, const void *filename, int mode)
{
    const char *open_mode = NULL;
    FILE *file = NULL;

    if ((mode & 3) == 1)
        open_mode = "rb";
    else if (mode & 4)
        open_mode = "r+b";
    else if (mode & 8)
        open_mode = "wb";

    if (filename != NULL && open_mode != NULL)
        file = fopen64(filename, open_mode);
    return file;
}

void *call_zopen64(const zlib_filefunc64_32_def *funcs, const void *filename, int mode)
{
    open64_file_func open64 = funcs->zfile_func64.zopen64_file;
    void *opaque = funcs->zfile_func64.opaque;
    if (__builtin_expect(open64 != 0, 1)) {
        [[gnu::musttail]] return open64(opaque, filename, mode);
    }
    return funcs->zopen32_file(opaque, (const char *)filename, mode);
}

long call_zseek64(const zlib_filefunc64_32_def *funcs, void *stream, ZPOS64_T offset, int origin)
{
    seek64_file_func seek64 = funcs->zfile_func64.zseek64_file;
    void *opaque = funcs->zfile_func64.opaque;
    if (__builtin_expect(seek64 != 0, 1))
        return seek64(opaque, stream, offset, origin);
    [[gnu::musttail]] return funcs->zseek32_file(opaque, stream, (unsigned long)offset, origin);
}

ZPOS64_T call_ztell64(const zlib_filefunc64_32_def *funcs, void *stream)
{
    void *opaque = funcs->zfile_func64.opaque;
    if (funcs->zfile_func64.zseek64_file)
        return funcs->zfile_func64.ztell64_file(opaque, stream);

    ZPOS64_T position = (ZPOS64_T)funcs->ztell32_file(opaque, stream);
    return position == UINT32_MAX ? UINT64_MAX : position;
}

void fill_zlib_filefunc64_32_def_from_filefunc32(zlib_filefunc64_32_def *dest, const zlib_filefunc_def *src)
{
    open_file_func open32 = src->zopen_file;
    dest->zfile_func64.zopen64_file = NULL;
    dest->zopen32_file = open32;
    dest->zfile_func64.zread_file = src->zread_file;
    write_file_func write = src->zwrite_file;
    dest->zfile_func64.ztell64_file = NULL;
    dest->zfile_func64.zwrite_file = write;
    close_file_func close = src->zclose_file;
    dest->zfile_func64.zseek64_file = NULL;
    dest->zfile_func64.zclose_file = close;
    dest->zfile_func64.zerror_file = src->zerror_file;
    dest->zfile_func64.opaque = src->opaque;
    dest->zseek32_file = src->zseek_file;
    dest->ztell32_file = src->ztell_file;
}

void fill_fopen_filefunc(zlib_filefunc_def *funcs)
{
    funcs->zopen_file = sub_1220;
    funcs->zread_file = sub_1200;
    funcs->zwrite_file = sub_11e0;
    funcs->ztell_file = sub_11d0;
    funcs->zseek_file = sub_11a0;
    funcs->zclose_file = sub_1190;
    funcs->zerror_file = sub_1180;
    funcs->opaque = NULL;
}

void fill_fopen64_filefunc(zlib_filefunc64_def *funcs)
{
    funcs->zopen64_file = sub_12b0;
    funcs->zread_file = sub_1200;
    funcs->zwrite_file = sub_11e0;
    funcs->ztell64_file = sub_12a0;
    funcs->zseek64_file = sub_1270;
    funcs->zclose_file = sub_1190;
    funcs->zerror_file = sub_1180;
    funcs->opaque = NULL;
}
