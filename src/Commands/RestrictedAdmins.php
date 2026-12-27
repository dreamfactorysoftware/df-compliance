<?php

namespace DreamFactory\Core\Compliance\Commands;

use DreamFactory\Core\Compliance\Components\RestrictedAdmin;
use Illuminate\Console\Command;

class RestrictedAdmins extends Command
{
    /**
     * The name and signature of the console command.
     *
     * @var string
     */
    protected $signature = 'df:restricted_admins';

    /**
     * The console command description.
     *
     * @var string
     */
    protected $description = 'List restricted administrators whose role covers all services.';

    /**
     * Execute the console command.
     */
    public function handle()
    {
        try {
            $admins = RestrictedAdmin::getAdminsCoveringAllServices();
        } catch (\Exception $e) {
            $this->error($e->getMessage());

            return self::FAILURE;
        }

        if (empty($admins)) {
            $this->info('No restricted administrator has a role that covers all services.');
        } else {
            $this->info('Restricted administrators whose role covers all services');
            $this->table(['Id', 'Email', 'Role', 'Tab'], $admins);
        }

        return self::SUCCESS;
    }
}
