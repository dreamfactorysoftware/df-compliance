# Change Log
All notable changes to this project will be documented in this file.
This project adheres to [Semantic Versioning](http://semver.org/).

## [Unreleased]
- The root administrator can let other administrators view the administrator list, read only: `system/compliance_setting/admins_visible_to_non_root` (off by default), reported in `system/environment` as `platform.admins_visible_to_non_root`.
- Changing a compliance setting without naming it in the path returns a 400 that says where the name goes.
- Creating and changing restricted administrators: unknown entries in `access_by_tabs` get a 400 that names them, and an account is saved together with its role.
- A restricted administrator keeps the role when the email address of the account changes.
- A restricted administrator becomes an ordinary administrator again when the root administrator saves the account with all tabs selected (`is_restricted_admin` is `false` and `access_by_tabs` has every tab; `roles` may be left out). The role made for the account is deleted. A role that others use stays, and only this account is taken off it in the apps `admin`, `api_docs` and `file_manager`. With `false` and fewer tabs, or none, the role stays as it is, and so does a role that has every tab already.
- Deleting an administrator also deletes the role made for the account, together or not at all. Roles that another account, a key, a service or a setting uses stay.
- Creating a restricted administrator replaces a role of the same name that an earlier account left and nothing uses. When another account has the role, the 400 names that account and the name to give the role. When something else uses it, the 400 says to rename it.
- `is_restricted_admin` is a setting of `system/admin`. `system/user` with the `admin` option answers it with a 400 that says so.
- A tab whose service is not on this server gives no access. Config, Files and Packages keep working with the services that are there. When the service is there again, saving the account with the tab selected gives the access.
- Tabs of a restricted administrator share some accesses. After saving, the role has the accesses of the selected tabs.
- `php artisan df:restricted_admins` lists restricted administrators whose role covers all services. The upgrade prints and logs the same list and changes no account.

## [0.6.1] - 2026-11-18
- Restricted administrators with the Config tab can be given Server Settings (`server_setting/*`) when a root administrator saves their account. Existing restricted administrators with the Config tab receive Server Settings on upgrade.
- An instance without a root administrator designates its lowest-id active administrator as root on upgrade; `php artisan df:root_admin` changes it.
- Administrator accounts, and the roles, role assignments and service access that belong to administrators, are created, changed and deleted by the root administrator. Scheduled tasks that run as another administrator are saved by the root administrator.
- Scheduled tasks that change administrator accounts or their roles must run as a root administrator.
- Requests the restricted-administrator rules decline receive a JSON 403 in the standard DreamFactory error format.
- Stability and reliability improvements.
