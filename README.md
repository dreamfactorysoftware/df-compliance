# df-compliance
DreamFactory Compliance Configuration Package

This is a service library for the DreamFactory platform containing API data compliance service and resources.
This is an add on to the DreamFactory Core library and requires the [df-core repository] (http://github.com/dreamfactorysoftware/df-core).


## Overview

DreamFactory is a secure, self-hosted enterprise data access platform that provides governed API access to any data source, connecting enterprise applications and on-prem LLMs with role-based access and identity passthrough.

## Root administrator

Admin management (creating, changing and removing administrators and assigning their roles) is reserved for the root administrator. Exactly one administrator is marked as root.

When the package's migrations run (for example when an open-source install moves to a commercial tier) and no administrator is marked as root yet, the active administrator with the lowest id is designated root automatically. If a root administrator already exists, or there are no active administrators, nothing changes.

To choose a different root administrator, run:

```bash
php artisan df:root_admin --admin_id=<id>
```

Without `--admin_id` the command lists the administrators and asks for an id (with a single administrator, that administrator is chosen). The previous root administrator is unmarked.

### Tabs of restricted administrators

A tab gives access to the services it stands for, for example `db` for Schema/Data or `files` and `logs` for Files. A tab whose service is not on this server gives no access. When the service is there again, select the tab and save the account.

Each restricted administrator has a role of its own, named `<email>'s role` after the address the account had when it was made. It is made and deleted with the account:

- Saving the account as the root administrator with every tab selected (`PATCH system/admin/{id}` with `is_restricted_admin` set to `false` and all tabs in `access_by_tabs`; `roles` may be left out, as `apps` and `users` include it) makes it an ordinary administrator again and deletes the role. With `false` and fewer tabs, or without `access_by_tabs`, the role stays as it is. A role that has all tabs already stays, too.
- Deleting the account deletes the role, too.
- A role that another account, a key, a service or a setting uses is not deleted. The account is only taken off it in the apps `admin`, `api_docs` and `file_manager`.
- Creating an account replaces a role of that name when nothing uses it. When it is in use, the request gets a 400 that names the account that has the role, or says that it is used elsewhere. Rename the role first.

To list restricted administrators whose role covers all services, with account id, email, role and tab, run:

```bash
php artisan df:restricted_admins
```

The command only reads. Several tabs can have the same access; the list then names each of them. The migrations of the package print and log the same list. Saving such an account as the root administrator gives its role the access of the selected tabs. Accesses that were added to the role by hand with other values stay.

### Letting other administrators view administrators

By default only the root administrator can see the administrator list. The root administrator can let every other administrator view it, read only:

```bash
# turn on (root administrator's session)
curl -X PATCH https://<host>/api/v2/system/compliance_setting/admins_visible_to_non_root \
  -H "X-DreamFactory-Session-Token: <token>" -H "Content-Type: application/json" \
  -d '{"value": true}'
```

The admin console's Admins page has the same switch for the root administrator.

- With the setting on, any administrator who is not root, restricted administrators included, can list and view administrators (`GET system/admin`). Creating, changing and deleting them stays with the root administrator.
- Administrators can read the setting (`GET system/compliance_setting`). Restricted administrators read it from `system/environment`, which reports it as `platform.admins_visible_to_non_root`. Only the root administrator can change it.
- The setting is stored in the `compliance_settings` table. It is off until someone turns it on.
