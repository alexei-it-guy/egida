# Roadmap

Phase 2 includes typed handlers for file existence/content/permissions, services, packages, sysctl
values, SSH configuration, trusted command output, and progressive privilege scheduling.

The remote foundation, privilege controls, SSH inventory with `ProxyJump`, and parallel host
auditing are implemented. RPM and APK package queries and Fedora/RHEL-family and Alpine audit
rules are supported through registered read-only handlers.

Remaining work: end-to-end Alpine SSH validation, broader RPM-family integration coverage on
AlmaLinux/RHEL, Docker-based SSH integration tests, and audit resume support. Remediation is out
of scope for version 1.0.
