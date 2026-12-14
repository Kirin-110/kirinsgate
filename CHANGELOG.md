# Changelog

## Unreleased (Roadmap for 0.2.0)

- 5-sample rolling DNS stabilization window (prioritize resolvers matching the VPN IP's country or allowed countries so anycast PoP hops like LV ↔ LT ↔ PL do not cause false DNS-leak warnings).

## 0.1.0

Initial open-source release of **Kirins;Gate** (GPL-3.0), forked from the last open-source commit (`e01c7c4`) of `ef1m03/kordon`.

- Full rebranding to Kirins;Gate with original icons and zero hardcoded personal domains.
- Configurable self-hosted infrastructure and custom subdomain names via `config.yaml`, build `-ldflags`, and `deploy/` templates.
- Linux and Windows support with Core Protection upgrades (Group A), Extension/CLI/UI/Signed Updates (Group B), and Self-Hosted Cloud/Telegram Remote/IP Reputation (Group C).
