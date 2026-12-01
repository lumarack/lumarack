# EnvironmentTag

The environment tag shows a host's risk level (prod, staging, lab) as an outlined word in the environment's colour.

It appears on every host row, in the host detail header, and on terminal and BMC tabs. Tabs also carry a 3px top edge in the same colour (`lr-tab--prod` and siblings), so the environment stays visible when the tab label is cut short.

The word is always present; colour alone never marks an environment. The consumer provides the environment, which comes from the host's inherited settings.

A host for which no folder or override sets an environment shows "no env" with a dashed outline in `ink-200` (`lr-env--none`), so the tag is never missing and an unset environment is never mistaken for a safe one.
