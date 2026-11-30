# Input

Text input with a label above and optional help or error text below.

- The label is always visible (`lr-field__label`); placeholders are examples, never labels.
- `lr-input--mono` for values people compare character by character: CIDR ranges, IP addresses, hostnames, fingerprints.
- Errors set `aria-invalid="true"`, turn the border `status-crit`, and replace the help text with what to fix.

The consumer provides the label, the value, optional help text and the error message.
