#ifndef LUMARACK_GUARD_GTK3_H
#define LUMARACK_GUARD_GTK3_H

#include <stdint.h>

// luma_guard_start schedules the guard's setup on the GTK main loop, ahead
// of everything else (G_PRIORITY_HIGH). It may be called from any thread
// once; the strings are copied. data_home and cache_home are the XDG
// directories GLib and WebKit must be using.
void luma_guard_start(const char *filter_dir, const char *filter_json, const char *proxy_uri, const char *ignore_host,
                      const char *data_home, const char *cache_home);

#endif
