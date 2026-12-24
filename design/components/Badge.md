# Badge

Badges show a short status as a coloured dot beside a text label on `bg-200`.

Variants: `ok` (status-ok), `warn` (status-warn), `crit` (status-crit), `unknown` (status-unknown). The text stays `ink-200`, so it reads in every theme; the dot carries the colour, and the word carries the meaning.

Tabs have little room, so they use short marks instead of badges (agreed for 0.17); pane headers keep the full words. A mark (`lr-tabmark`) is a 16px icon, with a short word where one helps: Telnet (warning icon, "Telnet"), serial, VNC, and this computer ("Local"). The full words ("Telnet, unencrypted", "This computer") are the tooltip and what a screen reader says. A recorded terminal has a round `status-warn` mark with "R" (`lr-recmark`), named "Recording". It pulses for four seconds when it appears, then stays still, and never pulses with reduced motion.

Use badges for power state ("On", "Off"), health ("Healthy", "Fan alert") and vault state ("Sealed"). The consumer provides the variant and a label of one or two words.
