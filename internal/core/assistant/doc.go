// Package assistant asks a language model for a proposed command, macro or
// runbook, or an explanation of text the user selected (R0.12, G11).
//
// It only ever returns text. It has no way to reach a host, and no tool is
// offered to the model, so nothing the model says can run by itself (T147):
// a user who likes a proposal carries it into the Run Command, macro or
// runbook editor, where rights, confirmations, limits and audit apply as to
// anything typed there. Host names, selected text and the model's answer are
// all untrusted (T148).
//
// The provider's API key is in the vault, is used only here and is never
// returned (T150). Only what Preview shows is sent (T149), only to the
// address an administrator set (T151), within the limits below (T153).
package assistant
