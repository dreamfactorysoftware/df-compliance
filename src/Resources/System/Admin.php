<?php

namespace DreamFactory\Core\Compliance\Resources\System;

use DreamFactory\Core\Compliance\Models\AdminUser;
use DreamFactory\Core\Models\Role;
use DreamFactory\Core\Models\UserAppRole;
use DreamFactory\Core\System\Resources\Admin as SystemAdmin;

/**
 * The system/admin resource. Its model saves the role of a restricted admin
 * together with the account, before an invitation is sent.
 */
class Admin extends SystemAdmin
{
    /**
     * @var string DreamFactory\Core\Models\BaseSystemModel Model Class name.
     */
    protected static $model = AdminUser::class;

    /**
     * {@inheritdoc}
     */
    protected function sendInvite($userId, $deleteOnError = false)
    {
        $role = Role::whereName(AdminUser::whereId($userId)->value('email') . "'s role")
            ->whereIn('id', UserAppRole::whereUserId($userId)->select('role_id'))->first();

        try {
            return parent::sendInvite($userId, $deleteOnError);
        } catch (\Exception $e) {
            // a new account is removed again when it cannot be invited, and its role with it
            if ($deleteOnError && $role) {
                $role->delete();
            }
            throw $e;
        }
    }
}
