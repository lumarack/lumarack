//go:build linux && cgo && gtk3 && desktop && production

package main

/*
#cgo pkg-config: gtk+-3.0
#include <stdlib.h>
#include <gtk/gtk.h>

typedef struct {
	GtkWidget *dialog;
	GtkWidget *check;
	gboolean waited;
} lumarack_confirm_state;

static void lumarack_confirm_update(lumarack_confirm_state *s) {
	gtk_dialog_set_response_sensitive(GTK_DIALOG(s->dialog), GTK_RESPONSE_ACCEPT,
		s->waited && gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(s->check)));
}

static void lumarack_confirm_toggled(GtkToggleButton *b, gpointer p) {
	lumarack_confirm_update(p);
}

static gboolean lumarack_confirm_waited(gpointer p) {
	lumarack_confirm_state *s = p;
	s->waited = TRUE;
	lumarack_confirm_update(s);
	return G_SOURCE_CONTINUE;
}

static gboolean lumarack_confirm_expired(gpointer p) {
	lumarack_confirm_state *s = p;
	gtk_dialog_response(GTK_DIALOG(s->dialog), GTK_RESPONSE_CANCEL);
	return G_SOURCE_CONTINUE;
}

// lumarack_confirm runs the dialog on the GTK thread. Its accept button works
// only with the box ticked and after wait_ms; Cancel is the default, and the
// dialog closes itself after expire_ms. It returns 1 for an accept.
static int lumarack_confirm(const char *title, const char *question, const char *box,
		guint wait_ms, guint expire_ms) {
	lumarack_confirm_state s = {0};
	s.dialog = gtk_message_dialog_new(NULL, GTK_DIALOG_MODAL, GTK_MESSAGE_WARNING, GTK_BUTTONS_NONE, "%s", title);
	gtk_message_dialog_format_secondary_text(GTK_MESSAGE_DIALOG(s.dialog), "%s", question);
	s.check = gtk_check_button_new_with_label(box);
	gtk_box_pack_start(GTK_BOX(gtk_message_dialog_get_message_area(GTK_MESSAGE_DIALOG(s.dialog))),
		s.check, FALSE, FALSE, 0);
	GtkWidget *cancel = gtk_dialog_add_button(GTK_DIALOG(s.dialog), "Cancel", GTK_RESPONSE_CANCEL);
	gtk_dialog_add_button(GTK_DIALOG(s.dialog), "Turn on", GTK_RESPONSE_ACCEPT);
	gtk_dialog_set_default_response(GTK_DIALOG(s.dialog), GTK_RESPONSE_CANCEL);
	g_signal_connect(s.check, "toggled", G_CALLBACK(lumarack_confirm_toggled), &s);
	lumarack_confirm_update(&s);
	gtk_window_set_position(GTK_WINDOW(s.dialog), GTK_WIN_POS_CENTER);
	gtk_window_set_keep_above(GTK_WINDOW(s.dialog), TRUE);
	gtk_widget_show_all(s.dialog);
	gtk_widget_grab_focus(cancel);
	guint waiting = g_timeout_add(wait_ms, lumarack_confirm_waited, &s);
	guint expiring = g_timeout_add(expire_ms, lumarack_confirm_expired, &s);
	gint answer = gtk_dialog_run(GTK_DIALOG(s.dialog));
	int accepted = answer == GTK_RESPONSE_ACCEPT && s.waited &&
		gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(s.check));
	g_source_remove(waiting);
	g_source_remove(expiring);
	gtk_widget_destroy(s.dialog);
	return accepted;
}
*/
import "C"

import (
	"context"
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// As the Windows dialog (confirm_windows.go): how long the accept button is
// ignored, and when an unanswered dialog closes, inside the request's own
// timeout.
const (
	confirmAfter   = 2 * time.Second
	confirmTimeout = 25 * time.Second
)

// confirmLocalTerminal asks in a GTK dialog, which script in the page cannot
// answer (T111).
func confirmLocalTerminal(context.Context) (bool, error) {
	title, question, box := C.CString(localTerminalTitle), C.CString(localTerminalQuestion),
		C.CString(localTerminalCheckbox)
	defer C.free(unsafe.Pointer(title))
	defer C.free(unsafe.Pointer(question))
	defer C.free(unsafe.Pointer(box))
	var accepted C.int
	application.InvokeSync(func() {
		accepted = C.lumarack_confirm(title, question, box, C.guint(confirmAfter.Milliseconds()),
			C.guint(confirmTimeout.Milliseconds()))
	})
	return accepted == 1, nil
}
