# Attribution for the shipped SYN populations data

The shipped `populations.json` uses the datasets below.

## CESNET flow dataset (family joints)

Matej Hulák, Václav Bartoš, Tomáš Čejka (CESNET), "Transferability of TCP/IP-based OS fingerprinting models" datasets, Zenodo record 14703490, DOI 10.5281/zenodo. 14703490. Captured September 2024 License: Creative Commons Attribution 4.0 International (CC BY 4.0).

M. Hulák, V. Bartoš, T. Čejka, "Transferability of TCP/IP-based OS fingerprinting models," in Proc. 2025 IFIP Networking Conference (IFIP Networking), Limassol, Cyprus, May 26-30, 2025, IFIP Open Digital Library, 2025, ISBN 978-3-903176-72-0.

Contributed: per-family joint counts of (initial window, MSS, SYN size, option-presence set) over ~25.7 million decoded client flows.

## CESNET Idle OS Traffic (per-build SYN shapes)

Michaela Novotná, Václav Bartoš, Matej Hulák (CESNET), "CESNET Idle OS Traffic," Zenodo record 17162434, DOI 10.5281/zenodo.17162434, version 2 (captured September/October 2025). Copyright CESNET z.s.p.o. 2025. License: Creative Commons Attribution 4.0 International (CC BY 4.0).

Contributed: complete per-build SYN shapes (option layout order, window scale, window behaviour, TTL, DF/IP-ID behaviour) for 39 operating-system builds, read from the per-VM packet captures.