<?php

namespace DreamFactory\Core\Compliance\Resources\System;

use DreamFactory\Core\Compliance\Models\AdminUser;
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
}
