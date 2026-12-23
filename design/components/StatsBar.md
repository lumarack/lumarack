# Statistics bar

The line over or under the terminals for the focused pane's host: its name and environment tag, one bordered group per statistic, then the buttons that hide or move the bar.

- Each group has its own Lucide icon, a short name, tabular numbers and, for a share of a whole, a meter (4rem); CPU, memory and the network have a sparkline (5rem) beside the value it belongs to, so no legend is needed. Network shows an arrow down with what is received and an arrow up with what is sent, both on one scale.
- **High** and **critical** are said with an icon and the word as well as the fill colour: CPU, memory and disk from 80% and 90%, swap from 50% and 80%. Text never takes the status colour.
- A narrow bar drops the graphs first, then uptime and swap, load and hardware, the network and the meters; the narrowest keeps icon and number, and leaves the host name to the pane above (the environment tag stays). A high or critical group is never dropped.
- A real button lies over the values: it opens the detail dialog, with a larger graph of each statistic over the samples the page keeps (the pointer reads one sample) and checkboxes for what the bar shows. The choice is kept per device.
