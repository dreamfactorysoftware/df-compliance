<?php

namespace DreamFactory\Core\Compliance\Resources\System;

use DreamFactory\Core\Compliance\Models\AdminUser;
use DreamFactory\Core\Compliance\Models\ComplianceSetting as Settings;
use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\ForbiddenException;
use DreamFactory\Core\Resources\BaseRestResource;
use DreamFactory\Core\Utility\Session;

/**
 * system/compliance_setting: runtime settings of the compliance package.
 * Administrators can read them; only the root administrator can change them.
 * A restricted administrator's role does not include this resource: it reads
 * the values from system/environment.
 */
class ComplianceSetting extends BaseRestResource
{
    protected static function getResourceIdentifier()
    {
        return 'name';
    }

    protected function requireAdmin()
    {
        if (!boolval(session('user.is_sys_admin'))) {
            throw new ForbiddenException('Compliance settings are limited to administrators.');
        }
    }

    protected function requireRoot()
    {
        if (!AdminUser::isCurrentUserRootAdmin()) {
            throw new ForbiddenException('Only root admin can change compliance settings.');
        }
    }

    protected function settingName()
    {
        if (empty($this->resource)) {
            throw new BadRequestException('Name the setting in the path: system/compliance_setting/{name}.');
        }
        // definition() throws a 404 for unknown names
        Settings::row($this->resource);

        return $this->resource;
    }

    protected function audit($name, $from, $to)
    {
        \Log::build([
            'driver' => 'single', 'path' => storage_path('logs/dreamfactory.log'), 'level' => 'debug',
        ])->notice('Compliance setting changed', [
            'setting' => $name, 'from' => $from, 'to' => $to, 'user_id' => Session::getCurrentUserId(),
        ]);
    }

    protected function handleGET()
    {
        $this->requireAdmin();
        if (empty($this->resource)) {
            return ['resource' => Settings::rows()];
        }

        return Settings::row($this->settingName());
    }

    protected function handlePUT()
    {
        $this->requireAdmin();
        $this->requireRoot();
        $name = $this->settingName();
        $from = Settings::get($name);
        $row = Settings::set($name, $this->getPayloadData('value'));
        if ($from !== $row['value']) {
            $this->audit($name, $from, $row['value']);
        }

        return $row;
    }

    protected function handlePATCH()
    {
        return $this->handlePUT();
    }

    protected function getApiDocPaths()
    {
        $capitalized = camelize($this->getServiceName());
        $path = '/' . strtolower($this->name);
        $param = [['name' => 'name', 'in' => 'path', 'required' => true, 'schema' => ['type' => 'string']]];

        return [
            $path             => [
                'get' => [
                    'summary'     => 'List compliance settings.',
                    'description' => 'Administrators only. Shows each setting with its current value and default.',
                    'operationId' => 'get' . $capitalized . 'ComplianceSettings',
                    'responses'   => ['200' => ['description' => 'Success']],
                ],
            ],
            $path . '/{name}' => [
                'get'   => [
                    'summary'     => 'Retrieve one compliance setting.',
                    'operationId' => 'get' . $capitalized . 'ComplianceSetting',
                    'parameters'  => $param,
                    'responses'   => ['200' => ['description' => 'Success']],
                ],
                'patch' => [
                    'summary'     => 'Change a compliance setting. Root administrator only.',
                    'operationId' => 'update' . $capitalized . 'ComplianceSetting',
                    'parameters'  => $param,
                    'requestBody' => [
                        'content' => ['application/json' => ['schema' => [
                            'type' => 'object', 'properties' => ['value' => ['type' => 'boolean']],
                        ]]],
                    ],
                    'responses'   => ['200' => ['description' => 'Success']],
                ],
            ],
        ];
    }
}
