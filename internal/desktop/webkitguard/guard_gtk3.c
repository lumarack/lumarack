//go:build linux && cgo && gtk3

#include <gtk/gtk.h>
#include <webkit2/webkit2.h>
#include <stdarg.h>
#include <string.h>

#include "guard_gtk3.h"
#include "_cgo_export.h"

// Everything here runs on the GTK main thread (from idle callbacks and
// signal handlers), so the file-level state needs no lock.

#define GUARDED_KEY "lumarack-guarded"

static WebKitUserContentFilterStore *g_store;
static WebKitUserContentFilter *g_filter;
static GPtrArray *g_pending; // views waiting for the filter, each referenced
static gboolean g_failed;

typedef struct {
	char *filter_dir;
	char *filter_json;
	char *proxy_uri;
	char *ignore_host;
	char *data_home;
	char *cache_home;
} StartArgs;

static void fail(const char *fmt, ...) G_GNUC_PRINTF(1, 2);

// fail reports to Go once; the shell quits (fail closed).
static void fail(const char *fmt, ...) {
	va_list ap;
	va_start(ap, fmt);
	char *msg = g_strdup_vprintf(fmt, ap);
	va_end(ap);
	if (!g_failed) {
		g_failed = TRUE;
		// Fail closed now, not when Go gets round to quitting: hide every
		// window; decide-policy ignores everything from here on.
		GApplication *ga = g_application_get_default();
		if (ga != NULL && GTK_IS_APPLICATION(ga)) {
			for (GList *l = gtk_application_get_windows(GTK_APPLICATION(ga)); l != NULL; l = l->next) {
				gtk_widget_hide(GTK_WIDGET(l->data));
			}
		}
		lumarackGuardFailed(msg);
	}
	g_free(msg);
}

static const char *request_uri(WebKitPolicyDecision *d, WebKitPolicyDecisionType t, gboolean *new_window) {
	*new_window = FALSE;
	switch (t) {
	case WEBKIT_POLICY_DECISION_TYPE_NEW_WINDOW_ACTION:
		*new_window = TRUE;
		// fallthrough
	case WEBKIT_POLICY_DECISION_TYPE_NAVIGATION_ACTION: {
		WebKitNavigationAction *a = webkit_navigation_policy_decision_get_navigation_action(WEBKIT_NAVIGATION_POLICY_DECISION(d));
		WebKitURIRequest *r = a ? webkit_navigation_action_get_request(a) : NULL;
		return r ? webkit_uri_request_get_uri(r) : NULL;
	}
	case WEBKIT_POLICY_DECISION_TYPE_RESPONSE: {
		WebKitURIResponse *r = webkit_response_policy_decision_get_response(WEBKIT_RESPONSE_POLICY_DECISION(d));
		return r ? webkit_uri_response_get_uri(r) : NULL;
	}
	default:
		return NULL;
	}
}

// decide-policy is deny by default: only the app's own origin is used, no
// popup is ever opened, and a decision type this code does not know is
// ignored (T59, T91).
static gboolean on_decide_policy(WebKitWebView *view, WebKitPolicyDecision *d, WebKitPolicyDecisionType t, gpointer data) {
	gboolean new_window;
	const char *uri = request_uri(d, t, &new_window);
	if (!g_failed && !new_window && uri != NULL && lumarackAllowedURI((char *)uri)) {
		webkit_policy_decision_use(d);
	} else {
		webkit_policy_decision_ignore(d);
	}
	return TRUE;
}

static GtkWidget *on_create(WebKitWebView *view, WebKitNavigationAction *a, gpointer data) {
	return NULL; // window.open and target=_blank get no window
}

static gboolean on_permission_request(WebKitWebView *view, WebKitPermissionRequest *r, gpointer data) {
	webkit_permission_request_deny(r);
	return TRUE;
}

static gboolean on_context_menu(WebKitWebView *view, WebKitContextMenu *m, GdkEvent *e, WebKitHitTestResult *h, gpointer data) {
	return TRUE; // no menu (no "Open link", no "Inspect element")
}

static gboolean on_show_notification(WebKitWebView *view, WebKitNotification *n, gpointer data) {
	return TRUE;
}

static gboolean on_print(WebKitWebView *view, WebKitPrintOperation *op, gpointer data) {
	return TRUE; // no page-initiated print dialog ("Print to File")
}

static void harden_settings(WebKitWebView *view) {
	WebKitSettings *s = webkit_web_view_get_settings(view);
	webkit_settings_set_enable_developer_extras(s, FALSE);
	webkit_settings_set_enable_write_console_messages_to_stdout(s, FALSE);
	webkit_settings_set_javascript_can_open_windows_automatically(s, FALSE);
	webkit_settings_set_allow_modal_dialogs(s, FALSE);
	webkit_settings_set_enable_dns_prefetching(s, FALSE);
	webkit_settings_set_enable_site_specific_quirks(s, FALSE);
	webkit_settings_set_enable_media_stream(s, FALSE);
	webkit_settings_set_enable_encrypted_media(s, FALSE);
	webkit_settings_set_allow_file_access_from_file_urls(s, FALSE);
	webkit_settings_set_allow_universal_access_from_file_urls(s, FALSE);
	webkit_settings_set_enable_back_forward_navigation_gestures(s, FALSE);
#if WEBKIT_CHECK_VERSION(2, 38, 0)
	webkit_settings_set_enable_webrtc(s, FALSE);
#endif
}

static void add_filter(WebKitWebView *view) {
	webkit_user_content_manager_add_filter(webkit_web_view_get_user_content_manager(view), g_filter);
}

static void on_filter_saved(GObject *src, GAsyncResult *res, gpointer data) {
	GError *err = NULL;
	WebKitUserContentFilter *f = webkit_user_content_filter_store_save_finish(WEBKIT_USER_CONTENT_FILTER_STORE(src), res, &err);
	if (f == NULL) {
		fail("compiling the WebView content filter: %s", err ? err->message : "unknown error");
		g_clear_error(&err);
		return;
	}
	g_filter = f;
	if (g_pending != NULL) {
		for (guint i = 0; i < g_pending->len; i++) {
			WebKitWebView *v = g_ptr_array_index(g_pending, i);
			add_filter(v);
			g_object_unref(v);
		}
		g_ptr_array_free(g_pending, TRUE);
		g_pending = NULL;
	}
}

static void guard_view(WebKitWebView *view) {
	if (g_object_get_data(G_OBJECT(view), GUARDED_KEY) != NULL) {
		return;
	}
	g_object_set_data(G_OBJECT(view), GUARDED_KEY, GINT_TO_POINTER(1));
	g_signal_connect(view, "decide-policy", G_CALLBACK(on_decide_policy), NULL);
	g_signal_connect(view, "create", G_CALLBACK(on_create), NULL);
	g_signal_connect(view, "permission-request", G_CALLBACK(on_permission_request), NULL);
	g_signal_connect(view, "context-menu", G_CALLBACK(on_context_menu), NULL);
	g_signal_connect(view, "show-notification", G_CALLBACK(on_show_notification), NULL);
	g_signal_connect(view, "print", G_CALLBACK(on_print), NULL);
	harden_settings(view);
	if (g_filter != NULL) {
		add_filter(view);
	} else if (!g_failed) {
		if (g_pending == NULL) {
			g_pending = g_ptr_array_new();
		}
		g_ptr_array_add(g_pending, g_object_ref(view));
	}
}

static void find_view(GtkWidget *w, gpointer data) {
	WebKitWebView **out = data;
	if (*out != NULL) {
		return;
	}
	if (WEBKIT_IS_WEB_VIEW(w)) {
		*out = WEBKIT_WEB_VIEW(w);
		return;
	}
	if (GTK_IS_CONTAINER(w)) {
		gtk_container_forall(GTK_CONTAINER(w), find_view, data);
	}
}

static void guard_window(GtkWindow *win) {
	if (!GTK_IS_APPLICATION_WINDOW(win)) {
		return; // a dialog, not a Wails window
	}
	WebKitWebView *view = NULL;
	find_view(GTK_WIDGET(win), &view);
	if (view == NULL) {
		fail("a window has no WebKitWebView to guard");
		return;
	}
	guard_view(view);
}

static gboolean window_idle(gpointer data) {
	GtkWindow *win = data;
	guard_window(win);
	g_object_unref(win);
	return G_SOURCE_REMOVE;
}

// A window's native view is created inside gtk_application_window_new's
// caller, with the URL loaded in the same main-loop callback; the guard runs
// at the next iteration at high priority, before WebKit's first decision
// reaches the loop.
static void on_window_added(GtkApplication *app, GtkWindow *win, gpointer data) {
	g_idle_add_full(G_PRIORITY_HIGH, window_idle, g_object_ref(win), NULL);
}

// The filter must be compiled within a few seconds, or the app quits.
static gboolean filter_deadline(gpointer data) {
	if (g_filter == NULL) {
		fail("the WebView content filter was not ready in time");
	}
	return G_SOURCE_REMOVE;
}

static gboolean same_path(const char *a, const char *b) {
	return a != NULL && b != NULL && strcmp(a, b) == 0;
}

// under reports whether path is dir or inside it.
static gboolean under(const char *path, const char *dir) {
	size_t n = dir ? strlen(dir) : 0;
	return path != NULL && n > 0 && strncmp(path, dir, n) == 0 && (path[n] == '\0' || path[n] == '/');
}

static gboolean setup_idle(gpointer data) {
	StartArgs *a = data;
	GApplication *ga = g_application_get_default();
	if (ga == NULL || !GTK_IS_APPLICATION(ga)) {
		fail("no GtkApplication to guard");
		goto out;
	}

	g_signal_connect(ga, "window-added", G_CALLBACK(on_window_added), NULL);
	for (GList *l = gtk_application_get_windows(GTK_APPLICATION(ga)); l != NULL; l = l->next) {
		guard_window(GTK_WINDOW(l->data));
	}

	// The dead proxy, on the one data manager every Wails view shares.
	WebKitWebContext *ctx = webkit_web_context_get_default();
	WebKitWebsiteDataManager *dm = ctx ? webkit_web_context_get_website_data_manager(ctx) : NULL;
	if (dm == NULL) {
		fail("no default WebKit data manager");
		goto out;
	}
	const char *ignore[] = {a->ignore_host, NULL};
	WebKitNetworkProxySettings *ps = webkit_network_proxy_settings_new(a->proxy_uri, ignore);
	webkit_website_data_manager_set_network_proxy_settings(dm, WEBKIT_NETWORK_PROXY_MODE_CUSTOM, ps);
	webkit_network_proxy_settings_free(ps);

	// Website data and cache must be inside the data directory (T92): the
	// XDG variables were set before GTK started; check that GLib and
	// WebKit's own default directories followed them.
	const char *local_storage = webkit_website_data_manager_get_local_storage_directory(dm);
	const char *disk_cache = webkit_website_data_manager_get_disk_cache_directory(dm);
	if (!same_path(g_get_user_data_dir(), a->data_home) || !same_path(g_get_user_cache_dir(), a->cache_home) ||
	    !under(local_storage, a->data_home) || (disk_cache != NULL && !under(disk_cache, a->cache_home))) {
		fail("WebKit would store website data outside the data directory (data %s, cache %s)",
		     local_storage ? local_storage : "(none)", disk_cache ? disk_cache : "(none)");
		goto out;
	}

	// The content filter, compiled once and added to every view.
	g_timeout_add_seconds(10, filter_deadline, NULL);
	g_store = webkit_user_content_filter_store_new(a->filter_dir);
	GBytes *json = g_bytes_new(a->filter_json, strlen(a->filter_json));
	webkit_user_content_filter_store_save(g_store, "lumarack-isolation", json, NULL, on_filter_saved, NULL);
	g_bytes_unref(json);

out:
	g_free(a->filter_dir);
	g_free(a->filter_json);
	g_free(a->proxy_uri);
	g_free(a->ignore_host);
	g_free(a->data_home);
	g_free(a->cache_home);
	g_free(a);
	return G_SOURCE_REMOVE;
}

void luma_guard_start(const char *filter_dir, const char *filter_json, const char *proxy_uri, const char *ignore_host,
                      const char *data_home, const char *cache_home) {
	StartArgs *a = g_new0(StartArgs, 1);
	a->filter_dir = g_strdup(filter_dir);
	a->filter_json = g_strdup(filter_json);
	a->proxy_uri = g_strdup(proxy_uri);
	a->ignore_host = g_strdup(ignore_host);
	a->data_home = g_strdup(data_home);
	a->cache_home = g_strdup(cache_home);
	g_idle_add_full(G_PRIORITY_HIGH, setup_idle, a, NULL);
}
