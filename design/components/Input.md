# Input

Text input with a label above and optional help or error text below.

- The label is always visible (`lr-field__label`); placeholders are examples, never labels.
- `lr-input--mono` for values people compare character by character: CIDR ranges, IP addresses, hostnames, fingerprints.
- Errors set `aria-invalid="true"`, turn the border `status-crit`, and replace the help text with what to fix.

- A button beside fields stands in a form row (`lr-formrow`): it lines up with the inputs, below the labels, and help or an error under a field neither moves it nor widens the field. Do not align such a row yourself.

The consumer provides the label, the value, optional help text and the error message.
