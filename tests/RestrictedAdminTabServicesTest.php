<?php

namespace DreamFactory\Core\Testing;

use DreamFactory\Core\Compliance\Components\RestrictedAdmin;
use DreamFactory\Core\Compliance\Models\AdminUser;
use DreamFactory\Core\Models\App;
use DreamFactory\Core\Models\Role;
use DreamFactory\Core\Models\RoleServiceAccess;
use DreamFactory\Core\Models\Service;
use DreamFactory\Core\Models\UserAppRole;
use DreamFactory\Core\Utility\Session;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Log;
use PHPUnit\Framework\Attributes\DataProvider;
use ServiceManager;

/**
 * Tabs of restricted admins whose service is not on the server, and the list
 * of restricted admins whose role covers all services.
 *
 * Every test runs in a transaction, so the services are there again afterwards.
 */
class RestrictedAdminTabServicesTest extends TestCase
{
    const EMAIL = 'a-tabs@dreamfactory.com';
    const TABS = ['apps', 'users', 'roles', 'services', 'apidocs', 'schema/data', 'files', 'scripts', 'config', 'packages', 'limits', 'scheduler'];
    // the values of a tab for a service of its own
    const TAB_ACCESS = ['component' => '*', 'verb_mask' => 31, 'requestor_mask' => 3, 'filters' => [], 'filter_op' => 'AND'];

    public function setUp(): void
    {
        parent::setUp();
        Model::reguard(); // the first test of a run seeds the database without guards
        \Schema::enableForeignKeyConstraints();
        \DB::beginTransaction();
        $root = AdminUser::create(['name' => 'Root', 'email' => 'root-tabs@dreamfactory.com', 'is_active' => true]);
        $root->is_sys_admin = true;
        $root->is_root_admin = true;
        $root->save();
        Session::setUserInfoWithJWT($root);
    }

    public function tearDown(): void
    {
        AdminUser::setConsoleCommand(false);
        Session::flush();
        \DB::rollBack();
        \Cache::flush();
        parent::tearDown();
    }

    /**
     * @return array[] services that are not there, selected tabs, tabs of the role, services of its accesses with component '*'
     */
    public static function missingServices()
    {
        return [
            'schema/data'                => [['db'], ['schema/data'], ['roles'], []],
            'apidocs'                    => [['api_docs'], ['apidocs'], ['roles'], []],
            'schema/data next to users'  => [['db'], ['users', 'schema/data'], ['users', 'roles'], []],
            'files without files'        => [['files'], ['files'], ['roles', 'files'], ['logs']],
            'files without logs'         => [['logs'], ['files'], ['roles', 'files'], ['files']],
            'files without both'         => [['files', 'logs'], ['files'], ['roles'], []],
            'config without email'       => [['email'], ['config'], ['roles', 'config'], ['logs']],
            'config without logs'        => [['logs'], ['config'], ['roles', 'config'], ['email']],
            'config without both'        => [['email', 'logs'], ['config'], ['roles', 'config'], []],
            'packages without both'      => [['files', 'logs'], ['packages'], ['roles', 'packages'], ['system']],
            'config has the logs, too'   => [['files'], ['config'], ['roles', 'config'], ['email', 'logs']],
            'nothing missing'            => [[], ['schema/data', 'files'], ['roles', 'schema/data', 'files'], ['db', 'files', 'logs']],
        ];
    }

    #[DataProvider('missingServices')]
    public function testTabWithoutItsServiceGivesNoAccess($missing, $selected, $recognised, $services)
    {
        $this->removeServices($missing);
        $this->create($selected);

        $this->assertSame([], $this->withoutService());
        $this->assertSame($recognised, $this->tabs());
        $this->assertSame($services, $this->servicesOfRole());

        // the same for an account that is changed
        $this->save([]);
        $this->assertSame(['roles'], $this->tabs());
        $this->assertSame([], $this->servicesOfRole());
        $this->save($selected);
        $this->assertSame([], $this->withoutService());
        $this->assertSame($recognised, $this->tabs());
        $this->assertSame($services, $this->servicesOfRole());
    }

    public function testTabsAreRecognisedAfterTheirServiceWasDeleted()
    {
        $this->create(['config', 'schema/data', 'files', 'packages']);
        $rows = RoleServiceAccess::whereRoleId($this->roleId())->count();
        // logs is used by config, files and packages (with other verbs)
        $gone = RoleServiceAccess::whereRoleId($this->roleId())->whereIn('service_id', [
            ServiceManager::getServiceIdByName('email'), ServiceManager::getServiceIdByName('logs'), ServiceManager::getServiceIdByName('db'),
        ])->count();
        $this->removeServices(['email', 'logs', 'db']);

        $this->assertSame(4, $gone);
        $this->assertSame($rows - $gone, RoleServiceAccess::whereRoleId($this->roleId())->count());
        $this->assertSame([], $this->withoutService());
        $this->assertSame(['roles', 'files', 'config', 'packages'], $this->tabs());
    }

    public function testFilesIsNotRecognisedByTheLogsOfConfig()
    {
        $this->removeServices(['files']);
        $this->create(array_values(array_diff(self::TABS, ['files'])));

        $this->assertNotContains('files', $this->tabs());
        $this->assertContains('config', $this->tabs());
        $this->assertFalse(RestrictedAdmin::isAllTabs($this->tabs()));
    }

    public function testFilesKeepsTheLogsWithoutTheFilesService()
    {
        $this->removeServices(['files']);
        $this->create(['config', 'files']);
        $this->assertSame(['roles', 'config'], $this->tabs());
        $this->save(['files']);
        $this->assertSame(['logs'], $this->servicesOfRole());
        $this->assertSame(['roles', 'files'], $this->tabs());
        $this->save(['config', 'files']);
        $this->assertSame(['email', 'logs'], $this->servicesOfRole());
        $this->save(['users']);
        $this->assertSame([], $this->servicesOfRole());
        $this->assertSame(['users', 'roles'], $this->tabs());
    }

    /**
     * @return array[] tabs selected when the account is saved
     */
    public static function selections()
    {
        return ['selected' => [['users', 'schema/data']], 'not selected' => [['users']], 'another one' => [['users', 'files']]];
    }

    #[DataProvider('selections')]
    public function testSavingKeepsOnlyAccessesWithOtherValuesThanATab($tabs)
    {
        $this->removeServices(['db']);
        $this->create(['users']);
        $this->addAccess();
        $this->addAccess(['verb_mask' => 3]); // as in packages
        $this->assertSame(['users', 'roles'], $this->tabs());

        $byHand = [
            $this->addAccess(['component' => 'other/*']),
            $this->addAccess(['verb_mask' => 1]),
            $this->addAccess(['requestor_mask' => 1]),
            $this->addAccess(['filters' => [['name' => 'id', 'operator' => '=', 'value' => 1]]]),
        ];
        $this->save($tabs);

        $this->assertSame($byHand, $this->withoutService());
        $this->assertContains('users', $this->tabs());
        $this->assertNotContains('schema/data', $this->tabs());
    }

    /**
     * @return array[] tabs of the account, tabs it is saved with; several tabs of a pair have accesses in common
     */
    public static function changedSelections()
    {
        return [
            'config and files to users'    => [['config', 'files'], ['users']],
            'config and files to nothing'  => [['config', 'files'], []],
            'config to files'              => [['config'], ['files']],
            'files to config'              => [['files'], ['config']],
            'users and packages to limits' => [['users', 'packages'], ['limits']],
            'users and packages to apps'   => [['users', 'packages'], ['apps']],
            'files and packages to config' => [['files', 'packages'], ['config']],
            'limits and scheduler to apps' => [['limits', 'scheduler'], ['apps']],
            'one of three stays'           => [['config', 'files', 'packages'], ['packages']],
            'most to one'                  => [array_slice(self::TABS, 1), ['scheduler']],
            'one to most'                  => [['config'], array_slice(self::TABS, 1)],
        ];
    }

    #[DataProvider('changedSelections')]
    public function testARoleHasTheAccessesOfTheSelectedTabs($before, $after)
    {
        $this->create($after);
        $expected = $this->accesses();
        $this->save($before);
        $this->save($after);
        $this->assertSame($expected, $this->accesses());
        // saving the same tabs again changes nothing
        $this->save($after);
        $this->assertSame($expected, $this->accesses());
    }

    public function testSavingUsesTheServiceWhenItIsThere()
    {
        $this->create(['users']);
        $this->addAccess();
        $this->save(['users', 'schema/data']);

        $this->assertSame([], $this->withoutService());
        $this->assertSame(['db'], $this->servicesOfRole());
    }

    public function testAccessComesBackWithTheService()
    {
        $this->removeServices(['db', 'email']);
        $this->create(['schema/data', 'config']);
        \DB::table('service')->insert([
            ['name' => 'db', 'label' => 'db', 'type' => 'sqlite', 'is_active' => true],
            ['name' => 'email', 'label' => 'email', 'type' => 'local_email', 'is_active' => true],
        ]);
        ServiceManager::purge('db');
        $this->assertSame(['logs'], $this->servicesOfRole());

        $this->save(['schema/data', 'config']);
        $this->assertSame(['db', 'email', 'logs'], $this->servicesOfRole());
        $this->assertSame(['roles', 'schema/data', 'config'], $this->tabs());
    }

    public function testListNamesAccountRoleAndTab()
    {
        $this->removeServices(['db']);
        $this->create(['users']);
        $this->addAccess(['verb_mask' => 1]); // not the values of a tab
        $this->assertSame([], RestrictedAdmin::getAdminsCoveringAllServices());
        $this->assertStringContainsString('No restricted administrator', $this->command());

        $this->addAccess();
        $expected = ['id' => $this->id(), 'email' => self::EMAIL, 'role' => self::EMAIL . "'s role", 'tab' => 'schema/data'];
        $before = $this->stored();
        $this->assertSame([$expected], RestrictedAdmin::getAdminsCoveringAllServices());
        foreach ([1, 2] as $run) {
            $output = $this->command();
            foreach ($expected as $value) {
                $this->assertStringContainsString((string)$value, $output);
            }
        }
        $this->assertSame($before, $this->stored());

        // the service is there again: every tab with these values is named
        \DB::table('service')->insert(['name' => 'db', 'label' => 'db', 'type' => 'sqlite', 'is_active' => true]);
        ServiceManager::purge('db');
        $this->assertSame('apidocs, schema/data, files, config', RestrictedAdmin::getAdminsCoveringAllServices()[0]['tab']);

        $this->save(['users']);
        $this->assertSame([], RestrictedAdmin::getAdminsCoveringAllServices());
    }

    public function testListNamesOnlyTabsTheRoleCanHave()
    {
        $this->removeServices(['email', 'db']);
        $this->create(['config']);
        $this->addAccess();
        $this->assertSame('schema/data, config', RestrictedAdmin::getAdminsCoveringAllServices()[0]['tab']);

        $this->save(['users']);
        $this->addAccess();
        $this->assertSame('schema/data', RestrictedAdmin::getAdminsCoveringAllServices()[0]['tab']);
    }

    public function testUpgradeListsAndChangesNothing()
    {
        $this->removeServices(['db', 'email']);
        $this->create(['users', 'config']);
        $messages = [];
        Log::listen(function ($log) use (&$messages) {
            if ('warning' === $log->level) {
                $messages[] = $log->message;
            }
        });
        $this->migrate('2026_12_27_000000_list_restricted_admins_covering_all_services.php');
        $this->assertSame([], $messages);

        $this->addAccess();
        $before = $this->stored();

        foreach ([1, 2] as $run) {
            $messages = [];
            $this->migrate('2026_12_27_000000_list_restricted_admins_covering_all_services.php');
            $this->assertCount(1, $messages);
            $this->assertStringContainsString("id {$this->id()}, " . self::EMAIL, $messages[0]);
            $this->assertStringContainsString('tab: schema/data, config', $messages[0]);
            $this->assertSame($before, $this->stored());
        }

        // the upgrade that includes Server Settings adds to the role and removes nothing
        RoleServiceAccess::whereRoleId($this->roleId())->where('component', 'server_setting/*')->delete();
        $before = $this->stored()['role_service_access'];
        $this->migrate('2026_11_18_000100_include_server_settings_for_config_restricted_admins.php');
        $after = $this->stored()['role_service_access'];
        $this->assertSame(array_column($before, 'id'), array_column(array_slice($after, 0, count($before)), 'id'));
        $this->assertCount(count($before) + 1, $after);
        $this->assertCount(1, $this->withoutService());
    }

    public function testUpgradeGoesOnWhenTheListCannotBeMade()
    {
        $this->create(['users']);
        $this->addAccess();
        $services = ServiceManager::getFacadeRoot();
        $messages = [];
        Log::listen(function ($log) use (&$messages) {
            $messages[] = $log->message;
        });
        ServiceManager::swap(new class {
            public function getServiceIdByName()
            {
                throw new \Error('not now');
            }
        });
        try {
            $this->migrate('2026_12_27_000000_list_restricted_admins_covering_all_services.php');
        } finally {
            ServiceManager::swap($services);
        }

        $this->assertStringContainsString('not now', end($messages));
    }

    private function migrate($file)
    {
        // `php artisan migrate` has no session user
        $user = AdminUser::whereEmail('root-tabs@dreamfactory.com')->first();
        Session::flush();
        AdminUser::setConsoleCommand('migrate');
        (require dirname(__DIR__) . '/database/migrations/' . $file)->up();
        AdminUser::setConsoleCommand(false);
        Session::setUserInfoWithJWT($user);
    }

    private function command()
    {
        $this->assertSame(0, Artisan::call('df:restricted_admins'));

        return Artisan::output();
    }

    private function removeServices(array $names)
    {
        foreach (Service::whereIn('name', $names)->get() as $service) {
            $service->delete();
        }
        foreach ($names as $name) {
            ServiceManager::purge($name); // otherwise done when the transaction is over
            $this->assertNull(ServiceManager::getServiceIdByName($name));
        }
    }

    private function create(array $tabs)
    {
        $this->request('POST', 'admin', ['resource' => [[
            'name' => 'A', 'email' => self::EMAIL, 'is_active' => true, 'is_restricted_admin' => true, 'access_by_tabs' => $tabs,
        ]]]);
    }

    private function save(array $tabs)
    {
        $this->request('PATCH', 'admin/' . $this->id(), ['is_restricted_admin' => true, 'access_by_tabs' => $tabs]);
    }

    private function request($method, $resource, array $payload)
    {
        $response = ServiceManager::handleRequest('system', $method, $resource, [], [], $payload, null, false);
        $this->assertLessThan(300, $response->getStatusCode(), json_encode($response->getContent()));
    }

    /** An access without a service with the values of a tab, or the values given. */
    private function addAccess(array $values = [])
    {
        return RoleServiceAccess::create($values + ['role_id' => $this->roleId(), 'service_id' => null] + self::TAB_ACCESS)->id;
    }

    private function id()
    {
        return AdminUser::whereEmail(self::EMAIL)->value('id');
    }

    private function roleId()
    {
        return UserAppRole::whereUserId($this->id())->whereAppId(App::whereName('admin')->value('id'))->value('role_id');
    }

    private function tabs()
    {
        return RestrictedAdmin::getAccessibleTabsByRoleId($this->roleId());
    }

    private function withoutService()
    {
        return RoleServiceAccess::whereRoleId($this->roleId())->whereNull('service_id')->orderBy('id')->pluck('id')->all();
    }

    /** Names of the services the role has with component '*'. */
    private function servicesOfRole()
    {
        $ids = RoleServiceAccess::whereRoleId($this->roleId())->where('component', '*')->whereNotNull('service_id')->pluck('service_id');

        return Service::whereIn('id', $ids)->orderBy('name')->pluck('name')->all();
    }

    private function stored()
    {
        $rows = [];
        foreach (['user', 'role', 'role_service_access', 'user_to_app_to_role'] as $table) {
            $rows[$table] = \DB::table($table)->orderBy('id')->get()->map(fn($row) => (array)$row)->all();
        }

        return $rows;
    }

    /**
     * @return string[] service, component and verbs of every access of the role
     */
    private function accesses()
    {
        return RoleServiceAccess::whereRoleId($this->roleId())->get()
            ->map(fn($access) => "$access->service_id $access->component $access->verb_mask")->sort()->values()->all();
    }
}
