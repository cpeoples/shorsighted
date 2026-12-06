# SSD-CLOUD-CONFIG: Azure / GCP configuration

Front Door, Application Gateway, App Service and GCP load-balancer TLS minimums; self-managed certificates; SSH open to the internet.

**Azure and GCP configuration, read with HTTPS GET requests only (Azure: the built-in Reader role; GCP: the cloud-platform.read-only OAuth scope with roles/viewer).**

Post-quantum key exchange on Front Door, Application Gateway, App Service and Google load balancers is decided at the provider's edge, not by a customer setting, so the live `SSD-KEX` probe of each discovered hostname is the authority. This check covers what the probe cannot see:

- TLS minimums on Front Door custom domains, Application Gateway SSL policies (no policy = AppGwSslPolicy20150501 = TLS 1.0), App Service sites and their SCM endpoints, and GCP SSL policies (no policy = TLS 1.0, COMPATIBLE profile), the COMPATIBLE profile itself, and App Service sites with HTTPS Only off.
- Self-managed certificates that don't auto-renew (lifetimes drop to 100 days on 2027-03-15), expiry, and managed certificates stuck provisioning.
- NSG / firewall rules allowing SSH from the internet, with the public addresses they expose (probed by `SSD-SSH`).
- Private DNS zones and internal load balancers are reported config-only.

Run `shorsighted explain SSD-CLOUD-CONFIG` for the same text in your terminal.
