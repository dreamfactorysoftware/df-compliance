<?php

namespace DreamFactory\Core\Compliance\Models;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\NotFoundException;
use DreamFactory\Core\Utility\Session;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Runtime settings of the compliance package, stored in compliance_settings.
 * Only names in ALLOWED exist. A setting without a row has its default.
 */
class ComplianceSetting
{
    const TABLE = 'compliance_settings';

    /** Non-root administrators may list and view administrators (read only). */
    const ADMINS_VISIBLE_TO_NON_ROOT = 'admins_visible_to_non_root';

    const ALLOWED = [
        self::ADMINS_VISIBLE_TO_NON_ROOT => [
            'label'       => 'Non-root administrators can view administrators',
            'description' => 'When on, administrators who are not root can list and view administrator accounts. Only the root administrator can create, change or delete them.',
            'default'     => false,
        ],
    ];

    /** @var bool|null whether the table exists; checked once per request */
    protected static $tableExists = null;

    /** Forget cached state (tests). */
    public static function reset(): void
    {
        static::$tableExists = null;
    }

    protected static function tableExists(): bool
    {
        if (static::$tableExists === null) {
            try {
                static::$tableExists = Schema::hasTable(static::TABLE);
            } catch (\Throwable $e) {
                static::$tableExists = false;
            }
        }

        return static::$tableExists;
    }

    public static function exists(string $name): bool
    {
        return isset(static::ALLOWED[$name]);
    }

    protected static function definition(string $name): array
    {
        if (!static::exists($name)) {
            throw new NotFoundException("Compliance setting '$name' not found.");
        }

        return static::ALLOWED[$name];
    }

    /**
     * Current value. Before the migration has run, and on any read error, the default.
     */
    public static function get(string $name): bool
    {
        $default = static::definition($name)['default'];
        if (!static::tableExists()) {
            return $default;
        }
        try {
            $value = DB::table(static::TABLE)->where('name', $name)->value('value');
        } catch (\Throwable $e) {
            return $default;
        }

        return $value === null ? $default : $value === '1';
    }

    /**
     * @param mixed $value true/false, 1/0 or "true"/"false"
     *
     * @throws BadRequestException
     */
    public static function set(string $name, $value): array
    {
        static::definition($name);
        $bool = static::toBool($value);
        if ($bool === null) {
            throw new BadRequestException("Invalid value for '$name'. Use true or false.");
        }

        $now = date('Y-m-d H:i:s');
        $userId = static::currentUserId();
        $exists = DB::table(static::TABLE)->where('name', $name)->exists();
        if ($exists) {
            DB::table(static::TABLE)->where('name', $name)->update([
                'value'               => $bool ? '1' : '0',
                'last_modified_date'  => $now,
                'last_modified_by_id' => $userId,
            ]);
        } else {
            DB::table(static::TABLE)->insert([
                'name'                => $name,
                'value'               => $bool ? '1' : '0',
                'created_date'        => $now,
                'last_modified_date'  => $now,
                'created_by_id'       => $userId,
                'last_modified_by_id' => $userId,
            ]);
        }

        return static::row($name);
    }

    public static function row(string $name): array
    {
        $definition = static::definition($name);

        return [
            'name'        => $name,
            'label'       => $definition['label'],
            'description' => $definition['description'],
            'value'       => static::get($name),
            'default'     => $definition['default'],
        ];
    }

    public static function rows(): array
    {
        return array_map([static::class, 'row'], array_keys(static::ALLOWED));
    }

    protected static function toBool($value): ?bool
    {
        if (is_bool($value)) {
            return $value;
        }
        if ($value === 1 || $value === 0) {
            return (bool)$value;
        }
        if (is_string($value)) {
            $value = strtolower(trim($value));
            if (in_array($value, ['true', '1'], true)) {
                return true;
            }
            if (in_array($value, ['false', '0'], true)) {
                return false;
            }
        }

        return null;
    }

    protected static function currentUserId(): ?int
    {
        try {
            $id = Session::getCurrentUserId();
        } catch (\Throwable $e) {
            return null;
        }

        return $id ? (int)$id : null;
    }
}
