#include <stdio.h>
#include <stdint.h>
#include <sys/types.h>

extern FILE *fopen64(const char *restrict filename, const char *restrict mode);
extern int fseeko64(FILE *stream, int64_t offset, int whence);
extern int64_t ftello64(FILE *stream);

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

typedef struct {
    open_file_func zopen_file;
    read_file_func zread_file;
    write_file_func zwrite_file;
    tell_file_func ztell_file;
    seek_file_func zseek_file;
    close_file_func zclose_file;
    testerror_file_func zerror_file;
    void *opaque;
} zlib_filefunc_def;

typedef struct {
    open64_file_func zopen64_file;
    read_file_func zread_file;
    write_file_func zwrite_file;
    tell64_file_func ztell64_file;
    seek64_file_func zseek64_file;
    close_file_func zclose_file;
    testerror_file_func zerror_file;
    void *opaque;
} zlib_filefunc64_def;

typedef struct {
    zlib_filefunc64_def zfile_func64;
    open_file_func zopen32_file;
    tell_file_func ztell32_file;
    seek_file_func zseek32_file;
} zlib_filefunc64_32_def;

__attribute__((visibility("hidden"))) int sub_1180(void *opaque, void *stream);
__attribute__((visibility("hidden"))) int sub_1190(void *opaque, void *stream);
__attribute__((visibility("hidden"))) long sub_11a0(void *opaque, void *stream, unsigned long offset, int origin);
__attribute__((visibility("hidden"))) long sub_11d0(void *opaque, void *stream);
__attribute__((visibility("hidden"))) unsigned long sub_11e0(void *opaque, void *stream, const void *buffer, unsigned long size);
__attribute__((visibility("hidden"))) unsigned long sub_1200(void *opaque, void *stream, void *buffer, unsigned long size);
__attribute__((visibility("hidden"))) void *sub_1220(void *opaque, const char *filename, int mode);
__attribute__((visibility("hidden"))) long sub_1270(void *opaque, void *stream, ZPOS64_T offset, int origin);
__attribute__((visibility("hidden"))) ZPOS64_T sub_12a0(void *opaque, void *stream);
__attribute__((visibility("hidden"))) void *sub_12b0(void *opaque, const void *filename, int mode);

void *call_zopen64(const zlib_filefunc64_32_def *filefunc, const void *filename, int mode);
long call_zseek64(const zlib_filefunc64_32_def *filefunc, void *stream, ZPOS64_T offset, int origin);
ZPOS64_T call_ztell64(const zlib_filefunc64_32_def *filefunc, void *stream);
void fill_zlib_filefunc64_32_def_from_filefunc32(zlib_filefunc64_32_def *dest, const zlib_filefunc_def *src);
void fill_fopen_filefunc(zlib_filefunc_def *filefunc);
void fill_fopen64_filefunc(zlib_filefunc64_def *filefunc);

__attribute__((visibility("hidden"))) int sub_1180(void *opaque, void *stream)
{
    return ferror(stream);
}

__attribute__((visibility("hidden"))) int sub_1190(void *opaque, void *stream)
{
    return fclose(stream);
}

__attribute__((visibility("hidden"))) long sub_11a0(void *opaque, void *stream, unsigned long offset, int origin)
{
    if ((unsigned int)origin > 2U)
        return -1L;
    return fseek(stream, (long)offset, origin) != 0 ? -1L : 0L;
}

__attribute__((visibility("hidden"))) long sub_11d0(void *opaque, void *stream)
{
    return ftell(stream);
}

__attribute__((visibility("hidden"))) unsigned long sub_11e0(void *opaque, void *stream, const void *buffer, unsigned long size)
{
    return fwrite(buffer, 1, size, stream);
}

__attribute__((visibility("hidden"))) unsigned long sub_1200(void *opaque, void *stream, void *buffer, unsigned long size)
{
    return fread(buffer, 1, size, stream);
}

__attribute__((visibility("hidden"))) void *sub_1220(void *opaque, const char *filename, int mode)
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

__attribute__((visibility("hidden"))) long sub_1270(void *opaque, void *stream, ZPOS64_T offset, int origin)
{
    if ((unsigned int)origin > 2U)
        return -1L;
    return fseeko64(stream, (int64_t)offset, origin) != 0 ? -1L : 0L;
}

__attribute__((visibility("hidden"))) ZPOS64_T sub_12a0(void *opaque, void *stream)
{
    return (ZPOS64_T)ftello64(stream);
}

__attribute__((visibility("hidden"))) void *sub_12b0(void *opaque, const void *filename, int mode)
{
    const char *open_mode = NULL;
    if ((mode & 3) == 1)
        open_mode = "rb";
    else if (mode & 4)
        open_mode = "r+b";
    else if (mode & 8)
        open_mode = "wb";

    if (filename != NULL && open_mode != NULL)
        return fopen64(filename, open_mode);
    return NULL;
}

void *call_zopen64(const zlib_filefunc64_32_def *filefunc, const void *filename, int mode)
{
    if (filefunc->zfile_func64.zopen64_file)
        return filefunc->zfile_func64.zopen64_file(filefunc->zfile_func64.opaque, filename, mode);
    return filefunc->zopen32_file(filefunc->zfile_func64.opaque, filename, mode);
}

long call_zseek64(const zlib_filefunc64_32_def *filefunc, void *stream, ZPOS64_T offset, int origin)
{
    if (filefunc->zfile_func64.zseek64_file)
        return filefunc->zfile_func64.zseek64_file(filefunc->zfile_func64.opaque, stream, offset, origin);
    return filefunc->zseek32_file(filefunc->zfile_func64.opaque, stream, (unsigned long)offset, origin);
}

ZPOS64_T call_ztell64(const zlib_filefunc64_32_def *filefunc, void *stream)
{
    void *opaque = filefunc->zfile_func64.opaque;
    if (filefunc->zfile_func64.zseek64_file)
        return filefunc->zfile_func64.ztell64_file(opaque, stream);

    unsigned long position = (unsigned long)filefunc->ztell32_file(opaque, stream);
    return position == 0xffffffffUL ? UINT64_MAX : position;
}

void fill_zlib_filefunc64_32_def_from_filefunc32(zlib_filefunc64_32_def *dest, const zlib_filefunc_def *src)
{
    dest->zfile_func64.zopen64_file = NULL;
    dest->zopen32_file = src->zopen_file;
    dest->zfile_func64.zread_file = src->zread_file;
    dest->zfile_func64.zwrite_file = src->zwrite_file;
    dest->zfile_func64.ztell64_file = NULL;
    dest->zfile_func64.zseek64_file = NULL;
    dest->zfile_func64.zclose_file = src->zclose_file;
    dest->zfile_func64.zerror_file = src->zerror_file;
    dest->zfile_func64.opaque = src->opaque;
    dest->zseek32_file = src->zseek_file;
    dest->ztell32_file = src->ztell_file;
}

void fill_fopen_filefunc(zlib_filefunc_def *filefunc)
{
    filefunc->zopen_file = sub_1220;
    filefunc->zread_file = sub_1200;
    filefunc->zwrite_file = sub_11e0;
    filefunc->ztell_file = sub_11d0;
    filefunc->zseek_file = sub_11a0;
    filefunc->zclose_file = sub_1190;
    filefunc->zerror_file = sub_1180;
    filefunc->opaque = NULL;
}

void fill_fopen64_filefunc(zlib_filefunc64_def *filefunc)
{
    filefunc->zopen64_file = sub_12b0;
    filefunc->zread_file = sub_1200;
    filefunc->zwrite_file = sub_11e0;
    filefunc->ztell64_file = sub_12a0;
    filefunc->zseek64_file = sub_1270;
    filefunc->zclose_file = sub_1190;
    filefunc->zerror_file = sub_1180;
    filefunc->opaque = NULL;
}
