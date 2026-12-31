<?php

namespace DreamFactory\Core\Compliance\Http\Middleware;

use DreamFactory\Core\Compliance\Components\RestrictedAdmin;
use DreamFactory\Core\Compliance\Models\AdminUser;
use DreamFactory\Core\Compliance\Models\ComplianceSetting;
use DreamFactory\Core\Compliance\Utility\LicenseCheck;
use DreamFactory\Core\Compliance\Utility\MiddlewareHelper;
use DreamFactory\Core\Enums\Verbs;
use DreamFactory\Core\Exceptions\BadRequestException;

use Closure;

class HandleRestrictedAdmin
{
    // Request methods restricted admin logic use
    const RESTRICTED_ADMIN_METHODS = [Verbs::POST, Verbs::PUT, Verbs::PATCH];

    // system/admin sub-resources every admin may use for their own account
    const OWN_ACCOUNT_RESOURCES = ['profile', 'session', 'password'];

    private $method;

    /**
     * @param         $request
     * @param Closure $next
     *
     * @return mixed
     * @throws \Exception
     */
    function handle($request, Closure $next)
    {
        $this->method = $request->getMethod();

        // Authorize BEFORE running the downstream handler. A rejected caller
        // must never reach the handler, or the write commits before the 403.
        if (!static::isAdminManagementRequest($request)) {
            return $next($request);
        }

        if (!AdminUser::isCurrentUserRootAdmin()) {
            // The root admin can let other administrators read the admin list
            // (system/compliance_setting/admins_visible_to_non_root). Writes stay root-only.
            if (static::nonRootMayRead(
                $this->method,
                (bool)session('user.is_sys_admin'),
                ComplianceSetting::get(ComplianceSetting::ADMINS_VISIBLE_TO_NON_ROOT)
            )) {
                return $next($request);
            }

            return MiddlewareHelper::forbiddenResponse('Only root admin can manage admins.');
        }

        if (in_array($this->method, self::RESTRICTED_ADMIN_METHODS)) {
            $records = MiddlewareHelper::getRecords(MiddlewareHelper::getPayload($request));
            $isRestrictedAdmin = $this->isRestrictedAdmin($records);
            if ($isRestrictedAdmin && !LicenseCheck::isGoldLicense()) {
                return MiddlewareHelper::forbiddenResponse('Restricted admins are not available for your license. Please upgrade to Gold.');
            }

            // Checked for all records before the first one is saved. The
            // system/admin resource saves an admin together with its role.
            try {
                if ($isRestrictedAdmin && !static::isRoutedToAdmins($request)) {
                    throw new BadRequestException("Restricted admins are created and changed with system/admin.");
                }
                foreach ($records as $record) {
                    RestrictedAdmin::validateTabs($record['access_by_tabs'] ?? []);
                }
            } catch (BadRequestException $e) {
                return MiddlewareHelper::errorResponse($e);
            }
        }

        return $next($request);
    }

    /**
     * Does the request go to the system/admin endpoint, other than the caller's
     * own system/admin/profile, system/admin/session and system/admin/password,
     * or use the admin option of system/user.
     *
     * Targets from both the matched route parameters and the canonical request
     * path are considered.
     *
     * @param \Illuminate\Http\Request $request
     *
     * @return bool
     */
    /**
     * May an administrator who is not root make this admin request? Only reads,
     * only by an administrator account, and only when the root admin allows it.
     */
    public static function nonRootMayRead(string $method, bool $isSysAdmin, bool $enabled): bool
    {
        return $enabled && $isSysAdmin && strtoupper($method) === Verbs::GET;
    }

    public static function isAdminManagementRequest($request)
    {
        foreach (MiddlewareHelper::getRequestTargets($request) as $target) {
            if (static::isAdminsTarget($target)) {
                return true;
            }
            if (MiddlewareHelper::targetMatches($target, 'system', ['user']) && static::hasAdminOption($request)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Is the request dispatched to the system/admin resource itself (not to
     * the caller's own profile, session or password)
     *
     * @param \Illuminate\Http\Request $request
     *
     * @return bool
     */
    private static function isRoutedToAdmins($request)
    {
        $target = MiddlewareHelper::getRoutedTarget($request);

        return MiddlewareHelper::targetMatches($target, 'system', ['admin'], true) && static::isAdminsTarget($target);
    }

    /**
     * Does a target name the system/admin resource. The profile, session and
     * password sub-resources are matched by exact name.
     *
     * @param array $target
     *
     * @return bool
     */
    private static function isAdminsTarget($target)
    {
        return MiddlewareHelper::targetMatches($target, 'system', ['admin']) &&
            !in_array($target['resource'][1] ?? null, self::OWN_ACCOUNT_RESOURCES, true);
    }

    /**
     * Is the admin option set (it makes system/user work with admin accounts)
     *
     * @param \Illuminate\Http\Request $request
     *
     * @return bool
     */
    private static function hasAdminOption($request)
    {
        return MiddlewareHelper::isTrue($request->input('admin')) ||
            MiddlewareHelper::isTrue(MiddlewareHelper::getPayload($request)['admin'] ?? null);
    }

    /**
     * Do the records of the request ask for a restricted admin
     *
     * @param array $records
     *
     * @return bool
     */
    private function isRestrictedAdmin(array $records)
    {
        foreach ($records as $adminData) {
            if (is_array($adminData) && !empty($adminData['is_restricted_admin'])) {
                return true;
            }
        }

        return false;
    }
}
