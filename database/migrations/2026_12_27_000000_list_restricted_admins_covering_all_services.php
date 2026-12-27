<?php

use DreamFactory\Core\Compliance\Components\RestrictedAdmin;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Symfony\Component\Console\Output\ConsoleOutput;

/**
 * Lists restricted administrators whose role covers all services, for the
 * root administrator to look at. Printed and logged; nothing is changed.
 * `php artisan df:restricted_admins` shows the list at any time.
 */
return new class extends Migration
{
    /**
     * Only reads: a query that fails does not end a transaction.
     *
     * @var bool
     */
    public $withinTransaction = false;

    /**
     * Run the migrations.
     *
     * @return void
     */
    public function up()
    {
        try {
            foreach (['user', 'app', 'role', 'service', 'role_service_access', 'user_to_app_to_role'] as $table) {
                if (!Schema::hasTable($table)) {
                    return;
                }
            }

            $admins = RestrictedAdmin::getAdminsCoveringAllServices();
            if (empty($admins)) {
                return;
            }

            $lines = ['Restricted administrators whose role covers all services (php artisan df:restricted_admins):'];
            foreach ($admins as $admin) {
                $lines[] = "  id {$admin['id']}, {$admin['email']}, role: {$admin['role']}, tab: {$admin['tab']}";
            }
            (new ConsoleOutput())->writeln(['', ...$lines], ConsoleOutput::OUTPUT_RAW);
            Log::warning(implode(PHP_EOL, $lines));
        } catch (\Throwable $e) {
            Log::warning('Restricted administrators were not listed; php artisan df:restricted_admins lists them. ' . $e->getMessage());
        }
    }

    /**
     * Reverse the migrations.
     *
     * @return void
     */
    public function down()
    {
    }
};
