# Change Log
All notable changes to this project will be documented in this file.
This project adheres to [Semantic Versioning](http://semver.org/).

## [Unreleased]
- The root administrator can let other administrators view the administrator list, read only: `system/compliance_setting/admins_visible_to_non_root` (off by default), reported in `system/environment` as `platform.admins_visible_to_non_root`.
- Changing a compliance setting without naming it in the path returns a 400 that says where the name goes.
- Creating and changing restricted administrators: unknown entries in `access_by_tabs` get a 400 that names them, and an account is saved together with its role.
- A restricted administrator keeps the role when the email address of the account changes.
- `is_restricted_admin` is a setting of `system/admin`. `system/user` with the `admin` option answers it with a 400 that says so.

## [0.6.1] - 2026-11-18
- Restricted administrators with the Config tab can be given Server Settings (`server_setting/*`) when a root administrator saves their account. Existing restricted administrators with the Config tab receive Server Settings on upgrade.
- An instance without a root administrator designates its lowest-id active administrator as root on upgrade; `php artisan df:root_admin` changes it.
- Administrator accounts, and the roles, role assignments and service access that belong to administrators, are created, changed and deleted by the root administrator. Scheduled tasks that run as another administrator are saved by the root administrator.
- Scheduled tasks that change administrator accounts or their roles must run as a root administrator.
- Requests the restricted-administrator rules decline receive a JSON 403 in the standard DreamFactory error format.
- Stability and reliability improvements.
