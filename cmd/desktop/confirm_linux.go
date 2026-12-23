//go:build linux && cgo && gtk3 && desktop && production

package main

/*
#cgo pkg-config: gtk+-3.0
#include <stdlib.h>
#include <gtk/gtk.h>

typedef struct {
	GtkWidget *dialog;
	GtkWidget *accept;
	gint64 quiet_since;
	gint64 tabbed;
	gint64 wait_us;
	gboolean timed_out;
} lumarack_confirm_state;

static gboolean lumarack_confirm_enabled(lumarack_confirm_state *s) {
	return g_get_monotonic_time() - s->quiet_since >= s->wait_us;
}

static gboolean lumarack_confirm_armed(lumarack_confirm_state *s) {
	return lumarack_confirm_enabled(s) && g_get_monotonic_time() - s->tabbed >= s->wait_us;
}

static gboolean lumarack_confirm_tick(gpointer p) {
	lumarack_confirm_state *s = p;
	gtk_widget_set_sensitive(s->accept, lumarack_confirm_enabled(s));
	return G_SOURCE_CONTINUE;
}

// A key that types something for someone else starts the quiet time again;
// the keys that work the dialog do not.
static gboolean lumarack_confirm_key(GtkWidget *w, GdkEventKey *e, gpointer p) {
	lumarack_confirm_state *s = p;
	switch (e->keyval) {
	case GDK_KEY_Tab: case GDK_KEY_ISO_Left_Tab:
		s->tabbed = g_get_monotonic_time();
		break;
	case GDK_KEY_Return: case GDK_KEY_KP_Enter:
	case GDK_KEY_space: case GDK_KEY_Escape: case GDK_KEY_Shift_L: case GDK_KEY_Shift_R:
	case GDK_KEY_Control_L: case GDK_KEY_Control_R: case GDK_KEY_Alt_L: case GDK_KEY_Alt_R:
		break;
	default:
		s->quiet_since = g_get_monotonic_time();
		lumarack_confirm_tick(s);
	}
	return FALSE;
}

static gboolean lumarack_confirm_expired(gpointer p) {
	lumarack_confirm_state *s = p;
	s->timed_out = TRUE;
	gtk_dialog_response(GTK_DIALOG(s->dialog), GTK_RESPONSE_CANCEL);
	return G_SOURCE_CONTINUE;
}

// lumarack_confirm runs the dialog on the GTK thread. Cancel is the default,
// the accept button works after wait_ms without typing, and the dialog closes
// itself after expire_ms. It returns 1 for an accept and 2 for a timeout.
static int lumarack_confirm(const char *title, const char *question, const char *accept,
		const char *cancel, guint wait_ms, guint expire_ms) {
	lumarack_confirm_state s = {0};
	s.wait_us = (gint64)wait_ms * 1000;
	s.quiet_since = g_get_monotonic_time();
	s.dialog = gtk_message_dialog_new(NULL, GTK_DIALOG_MODAL, GTK_MESSAGE_WARNING, GTK_BUTTONS_NONE, "%s", title);
	gtk_message_dialog_format_secondary_text(GTK_MESSAGE_DIALOG(s.dialog), "%s", question);
	GtkWidget *no = gtk_dialog_add_button(GTK_DIALOG(s.dialog), cancel, GTK_RESPONSE_CANCEL);
	s.accept = gtk_dialog_add_button(GTK_DIALOG(s.dialog), accept, GTK_RESPONSE_ACCEPT);
	gtk_widget_set_sensitive(s.accept, FALSE);
	gtk_dialog_set_default_response(GTK_DIALOG(s.dialog), GTK_RESPONSE_CANCEL);
	g_signal_connect(s.dialog, "key-press-event", G_CALLBACK(lumarack_confirm_key), &s);
	gtk_window_set_position(GTK_WINDOW(s.dialog), GTK_WIN_POS_CENTER);
	gtk_window_set_keep_above(GTK_WINDOW(s.dialog), TRUE);
	gtk_widget_show_all(s.dialog);
	gtk_widget_grab_focus(no);
	guint ticking = g_timeout_add(200, lumarack_confirm_tick, &s);
	guint expiring = g_timeout_add(expire_ms, lumarack_confirm_expired, &s);
	gint answer = gtk_dialog_run(GTK_DIALOG(s.dialog));
	// An accept that came too early leaves the dialog open.
	while (answer == GTK_RESPONSE_ACCEPT && !lumarack_confirm_armed(&s)) {
		s.tabbed = g_get_monotonic_time();
		answer = gtk_dialog_run(GTK_DIALOG(s.dialog));
	}
	int result = 0;
	if (answer == GTK_RESPONSE_ACCEPT && lumarack_confirm_armed(&s)) {
		result = 1;
	} else if (s.timed_out) {
		result = 2;
	}
	g_source_remove(ticking);
	g_source_remove(expiring);
	gtk_widget_destroy(s.dialog);
	return result;
}
*/
import "C"

import (
	"context"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/lumarack/lumarack/internal/localterm"
)

// confirmLocalTerminal asks in a GTK dialog, which script in the page cannot
// answer (T111); confirm.go has its rules.
func confirmLocalTerminal(context.Context) (bool, error) {
	title, question := C.CString(localTerminalTitle), C.CString(localTerminalQuestion)
	accept, cancel := C.CString(confirmAccept), C.CString(confirmCancel)
	defer C.free(unsafe.Pointer(title))
	defer C.free(unsafe.Pointer(question))
	defer C.free(unsafe.Pointer(accept))
	defer C.free(unsafe.Pointer(cancel))
	var result C.int
	application.InvokeSync(func() {
		result = C.lumarack_confirm(title, question, accept, cancel, C.guint(confirmAfter.Milliseconds()),
			C.guint(confirmTimeout.Milliseconds()))
	})
	if result == 2 {
		return false, localterm.ErrTimedOut
	}
	return result == 1, nil
}
