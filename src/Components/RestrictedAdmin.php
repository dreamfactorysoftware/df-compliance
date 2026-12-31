<?php

namespace DreamFactory\Core\Compliance\Components;

use DreamFactory\Core\Compliance\Enums\ServiceRequestorTypes;
use DreamFactory\Core\Compliance\Enums\VerbsMask;
use DreamFactory\Core\Database\Schema\RelationSchema;
use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\ForbiddenException;
use DreamFactory\Core\Models\App;
use DreamFactory\Core\Models\Role;
use DreamFactory\Core\Models\RoleServiceAccess;
use DreamFactory\Core\Models\User;
use DreamFactory\Core\Models\UserAppRole;
use DreamFactory\Core\Utility\Session;
use Illuminate\Support\Arr;
use ServiceManager;

/**
 * Services access by tabs for admin role
 */
class RestrictedAdmin
{

    /**
     * Accessible tabs.
     *
     * @type array
     */
    protected $tabs = [];

    /**
     * User email.
     *
     * @type string
     */
    protected $email = "";

    /**
     * Role id to create service access.
     *
     * @type int
     */
    protected $roleId = 0;

    /**
     * Id of the admin account, 0 when it is not known.
     *
     * @type int
     */
    protected $userId = 0;

    /**
     * Default system service name
     *
     * @type int
     */
    const SYSTEM_SERVICE_NAME = "system";

    /**
     * Names of the roles made for restricted admins, as a pattern for "like"
     *
     * @type string
     */
    const ROLE_NAME_PATTERN = "%@%'s role";

    /**
     * Tables whose rows are a part of the role, or link it to an account
     *
     * @type array
     */
    const ROLE_PARTS = ["role_service_access", "lookup", "user_to_app_to_role"];

    /**
     * @param string $email
     * @param array $tabs
     * @param int $roleId
     * @param int $userId
     */
    public function __construct(string $email, array $tabs = [], int $roleId = 0, int $userId = 0)
    {
        $this->email = $email;
        $this->tabs = $tabs;
        $this->roleId = $roleId;
        $this->userId = $userId;
    }

    /**
     * Check a value given as access_by_tabs: a list of names of tabs.
     *
     * @param mixed $tabs
     *
     * @throws BadRequestException
     */
    public static function validateTabs($tabs)
    {
        $names = array_keys(self::getTabsAccessesMap(false));
        $allowed = 'Allowed names: ' . implode(', ', $names) . '.';
        if (!is_array($tabs) || !array_is_list($tabs)) {
            throw new BadRequestException("'access_by_tabs' must be a list of names. $allowed");
        }

        $unknown = array_filter($tabs, function ($tab) use ($names) {
            return !in_array($tab, $names, true);
        });
        if (!empty($unknown)) {
            $unknown = implode(', ', array_map(function ($tab) {
                return is_string($tab) ? "'$tab'" : json_encode($tab);
            }, $unknown));
            throw new BadRequestException("Unknown name in 'access_by_tabs': $unknown. $allowed");
        }
    }

    /**
     * Create role and its service accesses. A role with the same name that
     * nobody and nothing uses, left by an earlier account, is replaced.
     *
     * @throws \Exception
     */
    public function createRestrictedAdminRole()
    {
        $name = $this->email . "'s role";
        $existing = Role::whereName($name)->lockForUpdate()->first();
        if ($existing && $this->isRoleInUse($existing->id)) {
            $account = $this->getOtherAccounts($existing->id)->orderByDesc('is_sys_admin')->orderBy('id')->value('email');
            // getRole() finds the role of an account by this name
            throw new BadRequestException("There is already a role named '$name'. " . ($account ?
                "The account '$account' has it. Rename the role to '$account's role' first." :
                "It is used elsewhere. Rename it first."));
        }
        if ($existing) {
            $this->deleteRoleById($existing->id);
        }
        $role = Role::create(["name" => $name, "description" => $this->email . "'s admin role", "is_active" => 1,
            "role_service_access_by_role_id" => $this->getRoleServiceAccess($this->tabs)]);
        $this->roleId = $role["id"];
    }

    /**
     * Update role and its service accesses.
     *
     * @param bool $onlyAdd for migrations: no access of the role is removed
     *
     * @throws \DreamFactory\Core\Exceptions\BadRequestException
     * @throws \Exception
     */
    public function updateRestrictedAdminRole(bool $onlyAdd = false)
    {
        $role = $this->getRole();
        $this->validateCurrentUser();
        if (isset($role["id"])) {
            $this->roleId = $role["id"];
            $roleData = Role::selectById($role["id"], ["related" => "role_service_access_by_role_id"]);
            if (!$onlyAdd) {
                $roleData["role_service_access_by_role_id"] = $this->removeAccessesWithoutService($roleData["role_service_access_by_role_id"]);
            }
            $roleData["role_service_access_by_role_id"] = $this->getUpdatedRoleAccesses($roleData["role_service_access_by_role_id"], $role["id"]);
            Role::updateById($role["id"], $roleData);
        } else {
            $this->createRestrictedAdminRole();
        }
    }

    /**
     * Delete role by user id. Of a role that is used elsewhere, too, only the
     * links of this account go.
     *
     * @throws \DreamFactory\Core\Exceptions\BadRequestException
     * @throws \Exception
     */
    public function deleteRole()
    {
        $role = $this->getRole();
        if ($role && $role["id"] > 0) {
            $this->isRoleInUse($role["id"]) ? $this->removeLinks($role["id"]) : $this->deleteRoleById($role["id"]);
        }
    }

    /**
     * Delete a role and forget what is cached of it.
     *
     * @param int $roleId
     *
     * @throws \Exception
     */
    public function deleteRoleById(int $roleId)
    {
        Role::deleteById($roleId);
        \Cache::forget('role:' . $roleId);
        // when the change is stored: until then other requests read the role from the database again
        \DB::afterCommit(function () {
            \Cache::flush();
        });
    }

    /**
     * Make the account an ordinary admin: its own role is deleted. Of any
     * other role only the links of this account go.
     *
     * @param int $roleId the role the account has in the admin app
     *
     * @throws \Exception
     */
    public function removeRestriction(int $roleId)
    {
        $this->validateCurrentUser();
        $this->getOwnRole()?->id === $roleId ? $this->deleteRoleById($roleId) : $this->removeLinks($roleId);
    }

    /**
     * Take the account off a role in the apps admin, api_docs and file_manager.
     *
     * @param int $roleId
     *
     * @return void
     */
    private function removeLinks(int $roleId)
    {
        $this->roleId = $roleId;
        $this->tabs = [];
        $this->handleUserAppRole(false, $this->userId);
    }

    /**
     * Returns user_to_app_to_role_by_user_id array to links Admin with new role.
     *
     * @param $isRestrictedAdmin
     * @param int $userId
     * @return void
     */
    public function handleUserAppRole($isRestrictedAdmin, $userId = 0)
    {
        // Links role to api docs and file manager apps if the tabs are specified
        $isApiDocsTabSpecified = isset($this->tabs) && in_array("apidocs", $this->tabs);
        $isFilesTabSpecified = isset($this->tabs) && in_array("files", $this->tabs);

        $this->forgetCachedAccess($userId);
        $this->handleUserAppRoleRelation($isRestrictedAdmin, $userId, "admin");
        $this->handleUserAppRoleRelation($isApiDocsTabSpecified, $userId, "api_docs");
        $this->handleUserAppRoleRelation($isFilesTabSpecified, $userId, "file_manager");
    }

    /**
     * Check if provided array contains all accessible tabs.
     *
     * @param array $tabs
     * @return bool
     */
    public static function isAllTabs(array $tabs)
    {
        $allAccessibleTabs = array_keys(self::getTabsAccessesMap(false));

        return $allAccessibleTabs == $tabs;
    }

    /**
     * Do the tabs give access to all tabs, in any order. A tab that is not
     * named counts when each of its accesses is an access of a named tab, too:
     * Roles has nothing that Apps and Users do not have.
     *
     * @param array $tabs
     * @return bool
     */
    public static function coversAllTabs(array $tabs)
    {
        $map = self::getTabsAccessesMap(false);
        $named = array_filter($map, fn($tabName) => in_array($tabName, $tabs, true), ARRAY_FILTER_USE_KEY);
        $accesses = array_merge(...array_values($named));
        foreach (array_diff_key($map, $named) as $tabAccesses) {
            if (Arr::first($tabAccesses, fn($access) => !in_array($access, $accesses)) !== null) {
                return false;
            }
        }

        return true;
    }

    /**
     * Get accessible tabs for UI
     *
     * @param int $roleId
     * @return array
     */
    public static function getAccessibleTabsByRoleId(int $roleId)
    {
        if (!UserAppRole::whereRoleId($roleId)->exists()) {
            return array_keys(self::getTabsAccessesMap(false));
        }

        return self::getTabsOfRole($roleId);
    }

    /**
     * Get the tabs a role gives access to, whether an account has the role or not
     *
     * @param int $roleId
     * @return array
     */
    private static function getTabsOfRole(int $roleId)
    {
        $tabsAccessesMap = self::getTabsAccessesMap(false);
        $roleServiceAccess = RoleServiceAccess::whereRoleId($roleId)->get()->toArray();

        foreach ($tabsAccessesMap as $tabName => $tabAccesses) {
            if (!self::hasAccessToTab($roleServiceAccess, $tabAccesses)) {
                $tabsAccessesMap = self::removeTab($tabsAccessesMap, $tabName);
            }
        }

        // Files without the files service has only the logs, which Config has, too: a tab with a
        // missing service is not recognised by accesses that all belong to another tab of the role
        foreach ($tabsAccessesMap as $tabName => $tabAccesses) {
            $onServer = self::getAccessesOnServer($tabAccesses);
            $ofOtherTabs = array_merge(...array_values(self::removeTab($tabsAccessesMap, $tabName)));
            if ($onServer !== $tabAccesses && Arr::first($onServer, fn($access) => !in_array($access, $ofOtherTabs)) === null) {
                $tabsAccessesMap = self::removeTab($tabsAccessesMap, $tabName);
            }
        }

        $tabs = array_keys($tabsAccessesMap);

        return $tabs;
    }

    /**
     * Get the role the account has in the admin app, or else the role by name.
     * A role keeps its name when the account gets another email. A role that
     * other accounts have, too, is changed only for the one it is named after.
     *
     * @return array|null
     */
    public function getRole()
    {
        $name = $this->email . "'s role";
        $role = $this->rolesInAdminApp()->where('name', 'like', self::ROLE_NAME_PATTERN)->first();
        if ($role && $role->name === $name) {
            return $role->toArray();
        }

        $role = $role ?? Role::whereName($name)->first();
        $isShared = $role && $this->userId > 0 &&
            UserAppRole::whereRoleId($role->id)->where('user_id', '!=', $this->userId)->exists();

        return $role && !$isShared ? $role->toArray() : null;
    }

    /**
     * Get the role made for the account: the one it has in the admin app, by
     * its name, as long as nobody and nothing else uses it.
     *
     * @return Role|null
     */
    public function getOwnRole()
    {
        // nobody else is given the role while it is about to be deleted
        $role = $this->rolesInAdminApp()->where('name', 'like', self::ROLE_NAME_PATTERN)->lockForUpdate()->first();

        return $role && !$this->isRoleInUse($role->id) ? $role : null;
    }

    /**
     * Get the id of the role the account has in the admin app, when the role
     * does not give access to all tabs.
     *
     * @return int|null
     */
    public function getRestrictingRoleId()
    {
        // nobody else is given the role while its accesses are read and it is about to be deleted
        $roleId = $this->rolesInAdminApp()->lockForUpdate()->value('id');

        return $roleId && !self::coversAllTabs(self::getTabsOfRole($roleId)) ? $roleId : null;
    }

    /**
     * @return \Illuminate\Database\Eloquent\Builder
     */
    private function rolesInAdminApp()
    {
        // without an admin app on this server there is no such role
        $links = UserAppRole::whereUserId($this->userId)->whereIn('app_id', App::whereName('admin')->select('id'));

        return Role::whereIn('id', $links->select('role_id'));
    }

    /**
     * Accounts that have the role in any app, without this one.
     *
     * @param int $roleId
     *
     * @return \Illuminate\Database\Eloquent\Builder
     */
    private function getOtherAccounts(int $roleId)
    {
        return User::whereIn('id', UserAppRole::whereRoleId($roleId)->select('user_id'))->where('id', '!=', $this->userId);
    }

    /**
     * Does another account have the role, or does anything else refer to it: a
     * key, a service, a limit, a setting of another package. Logs do not count.
     *
     * @param int $roleId
     *
     * @return bool
     */
    private function isRoleInUse(int $roleId)
    {
        if ($this->getOtherAccounts($roleId)->exists()) {
            return true;
        }

        // data masking may keep a row for every role: it says something about the role only with a setting that is on
        $hasSetting = fn($query) => $query->whereAny(array_values(array_intersect(
            ['enabled', 'enforce', 'enforce_ai', 'apply_always'],
            \Schema::getColumnListing('dm_role_access')
        )), true);
        // columns without a foreign key, some of packages that may not be installed
        $uses = [
            ['limits', 'role_id', [$roleId]],
            ['ai_chat_config', 'ai_role_id', [$roleId]],
            ['ai_budget', 'dimension_id', [$roleId], ['dimension_type' => 'role']],
            ['dm_caller_column', 'who', ["role:$roleId", "role:$roleId:ai"]],
        ];
        foreach ((new Role())->getReferences() as $reference) {
            if (in_array($reference->type, [RelationSchema::HAS_ONE, RelationSchema::HAS_MANY]) &&
                !in_array($reference->refTable, self::ROLE_PARTS)
            ) {
                $uses[] = [$reference->refTable, $reference->refField[0], [$roleId], 'dm_role_access' === $reference->refTable ? $hasSetting : []];
            }
        }
        foreach ($uses as $use) {
            [$table, $column, $values, $where] = $use + [3 => []];
            if (\Schema::hasTable($table) && \DB::table($table)->whereIn($column, $values)->where($where)->exists()) {
                return true;
            }
        }

        // a list of ids in one column
        $lists = \Schema::hasColumn('ai_connection_config', 'allowed_roles') ?
            \DB::table('ai_connection_config')->whereNotNull('allowed_roles')->pluck('allowed_roles')->all() : [];

        return Arr::first($lists, fn($list) => in_array($roleId, (array)json_decode($list, true))) !== null;
    }

    /**
     * Restricted admins whose role covers all services by an access that has
     * the values of a tab. Reads only.
     *
     * @return array[] id, email, role and tab. Several tabs have the same
     * values: those with a missing service are named, or else all that fit.
     */
    public static function getAdminsCoveringAllServices()
    {
        $admins = \DB::table('user_to_app_to_role')
            ->join('user', 'user.id', '=', 'user_to_app_to_role.user_id')
            ->join('role', 'role.id', '=', 'user_to_app_to_role.role_id')
            ->join('app', 'app.id', '=', 'user_to_app_to_role.app_id')
            ->where('app.name', 'admin')
            ->where('user.is_sys_admin', true)
            ->whereIn('role.id', RoleServiceAccess::whereNull('service_id')->select('role_id'))
            ->orderBy('user.id')->orderBy('role.id')
            ->get(['user.id', 'user.email', 'role.id as role_id', 'role.name as role']);

        $result = [];
        foreach ($admins as $admin) {
            $accesses = RoleServiceAccess::whereRoleId($admin->role_id)->get()->toArray();
            $tabs = $tabsWithoutService = [];
            foreach (self::getTabsAccessesMap(false) as $tab => $tabAccesses) {
                foreach ($tabAccesses as $tabAccess) {
                    if (!Arr::first($accesses, fn($access) => self::isTabAccessWithoutService($access, $tabAccess))) {
                        continue;
                    }
                    $tabs[$tab] = $tab;
                    $others = self::getAccessesOnServer($tabAccesses);
                    if (!in_array($tabAccess, $others) && (!$others || self::hasAccessToTab($accesses, $tabAccesses))) {
                        $tabsWithoutService[$tab] = $tab;
                    }
                }
            }
            if ($tabs) {
                $result[] = ['id' => $admin->id, 'email' => $admin->email, 'role' => $admin->role,
                    'tab' => implode(', ', $tabsWithoutService ?: $tabs)];
            }
        }

        return $result;
    }

    /**
     * Creates tab to role service accesses mapper
     *
     * @param bool $withDefault
     * @return array
     */
    private static function getTabsAccessesMap($withDefault = true)
    {
        $map = array(
            "apps" => array(
                array("component" => "app/*", "verbMask" => VerbsMask::getFullAccessMask()),
                array("component" => "service/*", "verbMask" => VerbsMask::GET_MASK),
                array("component" => "role/*", "verbMask" => VerbsMask::GET_MASK)
            ),
            "users" => array(
                array("component" => "user/*", "verbMask" => VerbsMask::getFullAccessMask()),
                array("component" => "role/*", "verbMask" => VerbsMask::GET_MASK),
                array("component" => "app/*", "verbMask" => VerbsMask::GET_MASK)
            ),
            "roles" => array(
                array("component" => "role/*", "verbMask" => VerbsMask::GET_MASK)
            ),
            "services" => array(
                array("component" => "service_type/", "verbMask" => VerbsMask::getFullAccessMask()),
                array("component" => "service/*", "verbMask" => VerbsMask::getFullAccessMask())
            ),
            "apidocs" => array(
                array("component" => "*", "verbMask" => VerbsMask::getFullAccessMask(), "serviceName" => "api_docs")
            ),
            "schema/data" => array(
                array("component" => "*", "verbMask" => VerbsMask::getFullAccessMask(), "serviceName" => "db")
            ),
            "files" => array(
                array("component" => "*", "verbMask" => VerbsMask::getFullAccessMask(), "serviceName" => "files"),
                array("component" => "*", "verbMask" => VerbsMask::getFullAccessMask(), "serviceName" => "logs"),
            ),
            "scripts" => array(
                array("component" => "event/*", "verbMask" => VerbsMask::getFullAccessMask()),
                array("component" => "event_script/*", "verbMask" => VerbsMask::getFullAccessMask()),
                array("component" => "script_type/*", "verbMask" => VerbsMask::getFullAccessMask())
            ),
            "config" => array(
                array("component" => "custom/*", "verbMask" => VerbsMask::getFullAccessMask()),
                array("component" => "cache/*", "verbMask" => VerbsMask::getFullAccessMask()),
                array("component" => "cors/*", "verbMask" => VerbsMask::getFullAccessMask()),
                array("component" => "email_template/*", "verbMask" => VerbsMask::getFullAccessMask()),
                array("component" => "lookup/*", "verbMask" => VerbsMask::getFullAccessMask()),
                array("component" => "", "verbMask" => VerbsMask::GET_MASK),
                array("component" => "*", "verbMask" => VerbsMask::getFullAccessMask(), "serviceName" => "logs"),
                array("component" => "*", "verbMask" => VerbsMask::getFullAccessMask(), "serviceName" => "email"),
                array("component" => "server_setting/*", "verbMask" => VerbsMask::getFullAccessMask(), "optional" => true)
            ),
            "packages" => array(
                array("component" => "package/*", "verbMask" => VerbsMask::getFullAccessMask()),
                array("component" => "app/*", "verbMask" => VerbsMask::GET_MASK),
                array("component" => "*", "verbMask" => VerbsMask::GET_MASK | VerbsMask::POST_MASK, "serviceName" => "logs"),
                array("component" => "*", "verbMask" => VerbsMask::GET_MASK | VerbsMask::POST_MASK, "serviceName" => "files"),
                array("component" => "*", "verbMask" => VerbsMask::GET_MASK, "serviceName" => "system"),
            ),
            "limits" => array(
                array("component" => "limit/*", "verbMask" => VerbsMask::getFullAccessMask()),
                array("component" => "limit_cache/*", "verbMask" => VerbsMask::getFullAccessMask()),
                array("component" => "user/", "verbMask" => VerbsMask::GET_MASK),
                array("component" => "role/", "verbMask" => VerbsMask::GET_MASK),
                array("component" => "", "verbMask" => VerbsMask::GET_MASK),
                array("component" => "service/", "verbMask" => VerbsMask::GET_MASK)
            ),
            "scheduler" => array(
                array("component" => "scheduler/*", "verbMask" => VerbsMask::getFullAccessMask()),
                array("component" => "", "verbMask" => VerbsMask::GET_MASK)
            ),
            "default" => array(
                array("component" => "role/*", "verbMask" => VerbsMask::GET_MASK),
                array("component" => "", "verbMask" => VerbsMask::GET_MASK),
                array("component" => "admin/*", "verbMask" => VerbsMask::GET_MASK),
                array("component" => "admin/profile", "verbMask" => VerbsMask::getFullAccessMask()),
                array("component" => "admin/password", "verbMask" => VerbsMask::getFullAccessMask())
            )
        );
        if ($withDefault == false) {
            return Arr::except($map, ["default"]);
        }
        return $map;
    }

    /**
     * Get service id by service name.
     *
     * @param string $name
     * @return int|null null when the service is not on this server
     */
    private static function getServiceIdByName(string $name)
    {
        return ServiceManager::getServiceIdByName($name);
    }

    /**
     * Get service name or default 'system'
     *
     * @param array $access
     * @return int
     */
    private static function getServiceName(array $access)
    {
        return $access["serviceName"] ?? self::SYSTEM_SERVICE_NAME;
    }

    /**
     * Does role provide access to the tab.
     *
     * @param array $roleServiceAccesses
     * @param array $tabAccess
     * @return bool
     */
    private static function hasAccessToTab(array $roleServiceAccesses, array $tabAccess)
    {
        $tabAccess = self::getAccessesOnServer($tabAccess);
        $hasAccess = !empty($tabAccess);
        foreach ($tabAccess as $access) {
            // optional entries are granted on create/update but not needed to detect the tab, so
            // restricted admins created before server_setting/* existed keep Config. The
            // 2026_11_18_000100 migration adds it to those roles; keep the flag for any role it skipped.
            if (!empty($access['optional'])) {
                continue;
            }
            if (!self::hasAccessToServiceComponent($roleServiceAccesses, $access)) {
                $hasAccess = false;
            }
        }

        return $hasAccess;
    }

    /**
     * The accesses of a tab whose service is on this server.
     *
     * @param array $tabAccesses
     * @return array
     */
    private static function getAccessesOnServer(array $tabAccesses)
    {
        return array_filter($tabAccesses, fn($access) => self::getServiceIdByName(self::getServiceName($access)) !== null);
    }

    /**
     * Has an access without a service exactly the values a tab uses for its
     * service. The system service is always there.
     *
     * @param array $roleAccess
     * @param array $tabAccess
     * @return bool
     */
    private static function isTabAccessWithoutService(array $roleAccess, array $tabAccess)
    {
        return $roleAccess["service_id"] === null &&
            self::getServiceName($tabAccess) !== self::SYSTEM_SERVICE_NAME &&
            $roleAccess["component"] === $tabAccess["component"] &&
            $roleAccess["verb_mask"] === $tabAccess["verbMask"] &&
            $roleAccess["requestor_mask"] === ServiceRequestorTypes::getAllRequestorTypes() &&
            empty($roleAccess["filters"]);
    }

    /**
     * Check role service access.
     *
     * @param array $roleServiceAccesses
     * @param array $serviceComponentAccess
     * @return bool
     */
    private static function hasAccessToServiceComponent(array $roleServiceAccesses, array $serviceComponentAccess)
    {
        return boolval(Arr::first($roleServiceAccesses, function ($roleAccess) use ($serviceComponentAccess) {
            return $roleAccess["component"] === $serviceComponentAccess["component"] &&
                $roleAccess["verb_mask"] === $serviceComponentAccess["verbMask"] &&
                $roleAccess["service_id"] === ServiceManager::getServiceIdByName(self::getServiceName($serviceComponentAccess));

        }));
    }

    /**
     * Hide a tab by name
     *
     * @param array $tabs
     * @param string $tabName
     * @return array
     */
    private static function removeTab(array $tabs, string $tabName)
    {
        return Arr::except($tabs, $tabName);
    }

    /**
     * Get role service access for given tabs
     *
     * @param array $tabs
     * @param bool $withDefault
     * @param bool $withTabs
     * @param bool $unique
     * @return array
     * @throws \Exception
     */
    private function getRoleServiceAccess($tabs = [], $withDefault = true, $withTabs = false, $unique = true)
    {
        $roleServiceAccess = array();

        if ($withDefault) {
            $roleServiceAccess = $this->getTabServiceAccesses($roleServiceAccess, "default", $withDefault, $withTabs, $unique);
        }

        foreach ($tabs as $tab) {
            $roleServiceAccess = $this->getTabServiceAccesses($roleServiceAccess, $tab, $withDefault, $withTabs, $unique);
        }

        return $roleServiceAccess;
    }

    /**
     * Get role service accesses for particular tab
     *
     * @param array $roleServiceAccess
     * @param $withDefault
     * @param $tab
     * @param $unique
     * @param $withTabs
     * @return array
     * @throws \Exception
     */
    private function getTabServiceAccesses($roleServiceAccess, $tab, $withDefault, $withTabs, $unique)
    {
        $map = self::getTabsAccessesMap($withDefault);

        foreach ($this->getTabServicesAccess($map[$tab]) as $access) {
            if ($unique) {
                if ($withTabs) $roleServiceAccess[$tab][] = $this->array_push_unique($access, $roleServiceAccess);
                else $roleServiceAccess = $this->array_push_unique($access, $roleServiceAccess);
            } else {
                if ($withTabs) $roleServiceAccess[$tab][] = $access;
                else $roleServiceAccess[] = $access;
            }
        }

        return $roleServiceAccess;
    }

    /**
     * Delete previous role service access
     *
     * @param array $deleteTabs
     * @param array $roleServiceAccess
     * @param array $selectedTabs
     * @return array
     * @throws \Exception
     */
    private function deleteRoleServiceAccesses(array $deleteTabs, array $roleServiceAccess, array $selectedTabs)
    {
        $deleteTabsServiceAccesses = $this->getRoleServiceAccess($deleteTabs, false);
        $serviceAccessesToDelete = $this->getRoleServiceAccessesForDeletion($deleteTabsServiceAccesses, $roleServiceAccess, $selectedTabs);

        foreach ($serviceAccessesToDelete as $deleteAccess) {
            foreach ($roleServiceAccess as $key => $access) {
                if ($access === $deleteAccess) {
                    $roleServiceAccess = $this->removeAccess($roleServiceAccess, $key);
                }
            }
        }

        return $roleServiceAccess;
    }

    /**
     * Remove accesses without a service that have the values of a tab, whether
     * the tab is selected or not. Accesses with other values stay.
     *
     * @param array $roleServiceAccess
     * @return array
     */
    private function removeAccessesWithoutService(array $roleServiceAccess)
    {
        $tabAccesses = array_merge(...array_values(self::getTabsAccessesMap(false)));
        foreach ($roleServiceAccess as $key => $access) {
            if (Arr::first($tabAccesses, fn($tabAccess) => self::isTabAccessWithoutService($access, $tabAccess))) {
                $roleServiceAccess = $this->removeAccess($roleServiceAccess, $key);
            }
        }

        return $roleServiceAccess;
    }

    /**
     * Set role_id null, so DF deletes it
     * @param $accesses
     * @param $key
     * @return array
     */
    private function removeAccess($accesses, $key)
    {
        if (isset($accesses[$key]["id"]) && isset($accesses[$key]["role_id"])) {
            $accesses[$key]["role_id"] = null;
            return $accesses;
        } else {
            unset($accesses[$key]);
        }
        return $accesses;
    }

    /**
     * Determine which role service accesses to remove.
     *
     * @param $deleteTabsServiceAccesses
     * @param $roleServiceAccess
     * @param $selectedTabs
     * @return array
     * @throws \Exception
     */
    private function getRoleServiceAccessesForDeletion($deleteTabsServiceAccesses, $roleServiceAccess, $selectedTabs)
    {
        $accessesToDelete = [];

        foreach ($deleteTabsServiceAccesses as $deleteAccess) {
            $existingAccessesToDelete = array_filter($roleServiceAccess, function ($roleAccess) use ($deleteAccess) {
                return $this->compareAccess($roleAccess, $deleteAccess);
            });
            if (count($existingAccessesToDelete) > 0) $accessesToDelete = array_merge($accessesToDelete, $existingAccessesToDelete);
        }

        $accessesToDelete = $this->filterDeleteAccesses($accessesToDelete, $selectedTabs);
        return $accessesToDelete;
    }

    /**
     * Compare two role service accesses.
     *
     * @param $access1
     * @param $access2
     * @return bool
     */
    private function compareAccess($access1, $access2)
    {
        return $access1["component"] === $access2["component"] && $access1["service_id"] === $access2["service_id"] && $access1["verb_mask"] === $access2["verb_mask"] && $access1["requestor_mask"] === $access2["requestor_mask"];
    }

    /**
     * Add role service access if there is no such one already defined for this role.
     *
     * @param $accesses
     * @param $accessesToAdd
     * @return array
     */
    private function addServiceAccess($accesses, $accessesToAdd)
    {
        foreach ($accessesToAdd as $key => $addAccess) {
            $exist = false;
            foreach ($accesses as $access) {
                if ($this->compareAccess($access, $addAccess)) {
                    $exist = true;
                }
            }
            if (!$exist) {
                $accesses[] = $addAccess;
            }
        }
        return $accesses;
    }

    /**
     * Leave out service accesses that a selected tab, or every restricted admin, uses.
     *
     * @param $accessesToDelete
     * @param $selectedTabs
     * @return array
     * @throws \Exception
     */
    private function filterDeleteAccesses($accessesToDelete, $selectedTabs)
    {
        $result = [];
        $usedAccesses = $this->getRoleServiceAccess($selectedTabs);

        foreach ($accessesToDelete as $deleteAccess) {
            if (!Arr::first($usedAccesses, fn($access) => $this->compareAccess($access, $deleteAccess))) {
                $result[] = $deleteAccess;
            }
        }
        return $result;
    }

    /**
     * Get role_service_access_by_role_id array to be added to the update admin request.
     *
     * @param array $roleServiceAccesses
     * @param $roleId
     * @return array
     * @throws \Exception
     */
    private function getUpdatedRoleAccesses(array $roleServiceAccesses, $roleId)
    {
        $accessibleTabs = self::getTabsOfRole($roleId);
        $tabsToAdd = array_diff($this->tabs, $accessibleTabs);
        $tabsToDelete = array_diff($accessibleTabs, $this->tabs);
        $roleServiceAccesses = $this->deleteRoleServiceAccesses($tabsToDelete, $roleServiceAccesses, $this->tabs);
        $roleServiceAccesses = $this->addServiceAccess($roleServiceAccesses, $this->getRoleServiceAccess($tabsToAdd, false));
        // kept tabs: only the optional accesses (server_setting/*), so a re-save grants them to roles that
        // predate them without re-adding rows a root admin narrowed
        $optional = [];
        foreach (array_intersect($this->tabs, $accessibleTabs) as $tab) {
            foreach (self::getTabsAccessesMap(false)[$tab] ?? [] as $access) {
                $sid = self::getServiceIdByName(self::getServiceName($access));
                $present = Arr::first($roleServiceAccesses, fn($r) => $r['component'] === $access['component'] && $r['service_id'] === $sid);
                if (!empty($access['optional']) && !$present) $optional[] = $access;
            }
        }
        $roleServiceAccesses = $this->addServiceAccess($roleServiceAccesses, $this->getTabServicesAccess($optional));
        return $roleServiceAccesses;
    }

    /**
     * Push role service access if exact same access is not in array.
     *
     * @param $access
     * @param array $roleServiceAccess
     * @return array
     */
    private function array_push_unique($access, array $roleServiceAccess)
    {
        if (!in_array($access, $roleServiceAccess)) {
            array_push($roleServiceAccess, $access);
        }
        return $roleServiceAccess;
    }

    /**
     * Get a role service accesses to be created for the role.
     *
     * @param array $params
     * @return array
     * @throws \Exception
     */
    private function getTabServicesAccess(array $params)
    {
        $result = array();
        // a tab whose service is not on this server gives no access
        foreach (self::getAccessesOnServer($params) as $access) {
            array_push($result, [
                "service_id" => self::getServiceIdByName(self::getServiceName($access)),
                "component" => $access["component"],
                "verb_mask" => $access["verbMask"],
                "requestor_mask" => ServiceRequestorTypes::getAllRequestorTypes(),
                "filters" => [],
                "filter_op" => "AND"]);
        }
        return $result;
    }

    /**
     * Get App ID by its name.
     *
     * @param string $appName
     * @return mixed
     */
    private function getAppIdByName(string $appName)
    {
        return App::whereName($appName)->first()["id"];
    }

    /**
     * Get userAppRole array to be added to the request for this relation to be created.
     *
     * @param string $appName
     * @param $userId
     * @return mixed
     */
    private function getUserAppRoleLink(string $appName, $userId)
    {
        return ["app_id" => $this->getAppIdByName($appName), "role_id" => $this->roleId, "user_id" => $userId];
    }

    /**
     * Check User App Role records existence .
     *
     * @param array $userAppRoleData
     * @return mixed
     */
    private function doesUserAppRoleExist(array $userAppRoleData)
    {
        return UserAppRole::whereUserId($userAppRoleData["user_id"])->whereAppId($userAppRoleData["app_id"])->whereRoleId($userAppRoleData["role_id"])->exists();
    }

    /**
     * Set user_id to null so it will be deleted.
     *
     * @param array $userAppRoleData
     */
    private function deleteUserAppRoleLink(array $userAppRoleData)
    {
        $userAppRole = UserAppRole::whereUserId($userAppRoleData["user_id"])->whereAppId($userAppRoleData["app_id"])->whereRoleId($userAppRoleData["role_id"])->first()->toArray();
        UserAppRole::deleteById($userAppRole['id']);
    }

    /**
     * Validate current user access
     *
     * @throws ForbiddenException
     */
    private function validateCurrentUser()
    {
        if (Session::hasRole()) {
            throw new ForbiddenException('RestrictedAdmins are not allowed to edit access by tabs.');
        }
    }

    /**
     * The access of the admin is read again from the database once the change
     * is stored, and also when it is not.
     *
     * @param int $userId
     */
    private function forgetCachedAccess($userId)
    {
        $forget = function () use ($userId) {
            \Cache::forget('user:' . $userId);
            \Cache::forget('role:' . $this->roleId);
            foreach (App::whereIn('name', ['admin', 'api_docs', 'file_manager'])->pluck('id') as $appId) {
                \Cache::forget(UserAppRole::makeRoleIdCacheKey($appId, $userId));
            }
        };
        \DB::afterCommit($forget);
        \DB::afterRollBack($forget);
    }

    /**
     * Delete or create userAppRole relation
     *
     * @param $isSpecified
     * @param $userId
     * @param $appName
     */
    private function handleUserAppRoleRelation($isSpecified, $userId, $appName)
    {
        // api docs and file manager may have been removed from this server
        if ('admin' !== $appName && !App::whereName($appName)->exists()) {
            return;
        }

        $userAppRoleLink = $this->getUserAppRoleLink($appName, $userId);
        $doesLinkExist = $this->doesUserAppRoleExist($userAppRoleLink);

        if ($isSpecified && !$doesLinkExist) {
            UserAppRole::createInternal($userAppRoleLink);
        } elseif (!$isSpecified && $doesLinkExist) {
            $this->deleteUserAppRoleLink($userAppRoleLink);
        }
    }
}