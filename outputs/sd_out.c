/* SD card output. SPDX-License-Identifier: MIT */
#include "outputs.h"

#include <furi_hal_rtc.h>
#include <storage/storage.h>
#include <stdio.h>

struct SdOut {
    Storage* storage;
    File* file;
};

SdOut* sd_out_open(const char* prefix, char* name_out, size_t name_len) {
    DateTime dt;
    furi_hal_rtc_get_datetime(&dt);
    snprintf(
        name_out,
        name_len,
        "%s_%04u%02u%02u_%02u%02u%02u.bin",
        prefix,
        dt.year,
        dt.month,
        dt.day,
        dt.hour,
        dt.minute,
        dt.second);

    char path[96];
    snprintf(path, sizeof(path), "%s/%s", STORAGE_APP_DATA_PATH_PREFIX, name_out);

    SdOut* sd = malloc(sizeof(SdOut));
    sd->storage = furi_record_open(RECORD_STORAGE);
    storage_simply_mkdir(sd->storage, STORAGE_APP_DATA_PATH_PREFIX);
    sd->file = storage_file_alloc(sd->storage);
    if(!storage_file_open(sd->file, path, FSAM_WRITE, FSOM_CREATE_ALWAYS)) {
        storage_file_free(sd->file);
        furi_record_close(RECORD_STORAGE);
        free(sd);
        return NULL;
    }
    return sd;
}

bool sd_out_write(SdOut* sd, const uint8_t* data, size_t len) {
    return storage_file_write(sd->file, data, len) == len;
}

void sd_out_close(SdOut* sd) {
    storage_file_close(sd->file);
    storage_file_free(sd->file);
    furi_record_close(RECORD_STORAGE);
    free(sd);
}
