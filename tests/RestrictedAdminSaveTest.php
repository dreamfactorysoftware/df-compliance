<?php

namespace DreamFactory\Core\Testing;

use DreamFactory\Core\Compliance\Components\RestrictedAdmin;
use DreamFactory\Core\Compliance\Http\Middleware\HandleRestrictedAdmin;
use DreamFactory\Core\Compliance\Models\AdminUser;
use DreamFactory\Core\Models\App;
use DreamFactory\Core\Models\Role;
use DreamFactory\Core\Models\RoleLookup;
use DreamFactory\Core\Models\RoleServiceAccess;
use DreamFactory\Core\Models\User;
use DreamFactory\Core\Models\UserAppRole;
use DreamFactory\Core\System\Components\ChangeLog;
use DreamFactory\Core\Utility\ResponseFactory;
use DreamFactory\Core\Utility\Session;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use PHPUnit\Framework\Attributes\DataProvider;
use ServiceManager;

/**
 * Saving and deleting restricted admins with system/admin: what is accepted in
 * access_by_tabs, and that an account and its role are saved and deleted together.
 *
 * Requests go through the middleware and the system/admin resource.
 */
class RestrictedAdminSaveTest extends TestCase
{
    const ROOT = 'root-save@dreamfactory.com';
    const TABS = ['apps', 'users', 'roles', 'services', 'apidocs', 'schema/data', 'files', 'scripts', 'config', 'packages', 'limits', 'scheduler'];

    /** @var bool did the last request reach the resource */
    private $reached = false;

    public function setUp(): void
    {
        parent::setUp();
        Model::reguard(); // the first test of a run seeds the database without guards
        \Schema::enableForeignKeyConstraints(); // off by default on SQLite
        $root = AdminUser::create(['name' => 'Root', 'email' => self::ROOT, 'is_active' => true]);
        $root->is_sys_admin = true;
        $root->is_root_admin = true;
        $root->save();
        Session::setUserInfoWithJWT($root);
    }

    public function tearDown(): void
    {
        AdminUser::setConsoleCommand(false);
        Session::flush();
        User::where('email', 'like', '%-save@dreamfactory.com')->delete();
        Role::where('name', 'like', '%-save@dreamfactory.com%')->delete();
        \Cache::flush();
        parent::tearDown();
    }

    /**
     * @return array[] method, access_by_tabs, what the message names
     */
    public static function invalidTabs()
    {
        $cases = [];
        foreach (['POST', 'PUT', 'PATCH'] as $method) {
            $cases["$method unknown name"] = [$method, ['users', 'userz'], "'userz'"];
            $cases["$method two unknown names"] = [$method, ['userz', 'users', 'default'], "'userz', 'default'"];
            $cases["$method other case"] = [$method, ['Users'], "'Users'"];
            $cases["$method text"] = [$method, 'users', 'must be a list of names'];
            $cases["$method number"] = [$method, [0], '0'];
            $cases["$method list in the list"] = [$method, [['users']], '["users"]'];
            $cases["$method names as keys"] = [$method, ['users' => true], 'must be a list of names'];
        }

        return $cases;
    }

    #[DataProvider('invalidTabs')]
    public function testInvalidTabsAreNamed($method, $tabs, $named)
    {
        $one = $this->admin('one');
        $two = $this->admin('two');
        $record = ['first_name' => 'Changed', 'is_restricted_admin' => true, 'access_by_tabs' => $tabs];
        $valid = ['first_name' => 'Changed', 'is_restricted_admin' => true, 'access_by_tabs' => ['users']];

        if ('POST' === $method) {
            $requests = [
                ['admin', ['resource' => [$this->record('new') + $record]]],
                ['admin', $this->record('new') + $record],
                ['admin', ['resource' => [$this->record('first') + $valid, $this->record('new') + $record]]],
            ];
        } else {
            $requests = [
                ['admin/' . $one->id, $record],
                ['admin', ['resource' => [['id' => $two->id] + $valid, ['id' => $one->id] + $record]]],
                ['admin', [['id' => $two->id] + $valid, ['id' => $one->id] + $record]],
            ];
        }

        $before = $this->stored();
        foreach ($requests as [$resource, $payload]) {
            $response = $this->send($method, $resource, $payload);
            $error = $this->content($response)['error'];

            $this->assertSame(400, $response->getStatusCode());
            $this->assertSame(['code', 'context', 'message', 'status_code'], array_keys($error));
            $this->assertSame(400, $error['code']);
            $message = html_entity_decode($error['message']);
            $this->assertStringContainsString('access_by_tabs', $message);
            $this->assertStringContainsString($named, $message);
            $this->assertStringContainsString(implode(', ', self::TABS), $message);
            $this->assertFalse($this->reached, 'the request reached the resource');
        }
        $this->assertSame($before, $this->stored());
    }

    public function testInvalidTabsAreNamedForAnAccountWithoutRestriction()
    {
        $before = $this->stored();
        $response = $this->send('POST', 'admin', ['resource' => [$this->record('new') + ['access_by_tabs' => ['userz']]]]);

        $this->assertSame(400, $response->getStatusCode());
        $this->assertSame($before, $this->stored());
    }

    /** The resource checks the names, too, for calls from a script. */
    public function testInvalidTabsAreNamedForAScript()
    {
        $before = $this->stored();
        $response = $this->callResource('POST', 'admin', ['resource' => [$this->restricted('new', ['userz'])]]);

        $this->assertSame(400, $response->getStatusCode());
        $this->assertStringContainsString('userz', json_encode($this->content($response)));
        $this->assertSame($before, $this->stored());
    }

    public function testEveryNameIsAccepted()
    {
        foreach (self::TABS as $i => $tab) {
            $response = $this->send('POST', 'admin', ['resource' => [$this->restricted("tab$i", [$tab])]]);
            $this->assertSame(201, $response->getStatusCode(), $tab);
            $this->assertContains($tab, RestrictedAdmin::getAccessibleTabsByRoleId($this->roleId("tab$i")));
        }
    }

    public function testAccountIsCreatedWithItsRole()
    {
        $response = $this->send('POST', 'admin', ['resource' => [
            $this->restricted('a', ['users', 'files']),
            $this->restricted('b', []),
            $this->restricted('c', self::TABS),
            $this->record('d') + ['is_restricted_admin' => false, 'access_by_tabs' => self::TABS],
        ]]);

        $this->assertSame(201, $response->getStatusCode());
        $this->assertSame(['resource' => array_map(function ($name) {
            return ['id' => $this->id($name)];
        }, ['a', 'b', 'c', 'd'])], $this->content($response));
        $this->assertSame(['admin', 'file_manager'], $this->apps('a'));
        $this->assertSame(9, RoleServiceAccess::whereRoleId($this->roleId('a'))->count());
        $this->assertSame(['admin'], $this->apps('b'));
        $this->assertSame(5, RoleServiceAccess::whereRoleId($this->roleId('b'))->count());
        $this->assertNull($this->roleId('c'));
        $this->assertNull($this->roleId('d'));
        $this->assertSame(2, Role::where('name', 'like', '%-save@dreamfactory.com%')->count());
    }

    public function testAccountIsCreatedWithItsRoleWhateverTheAnswerShows()
    {
        $response = $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users'])]], ['fields' => 'first_name']);

        $this->assertSame(201, $response->getStatusCode());
        $this->assertSame(['resource' => [['first_name' => 'A']]], array_map(function ($records) {
            return array_map(function ($record) {
                return array_intersect_key($record, ['first_name' => 1]);
            }, $records);
        }, $this->content($response)));
        $this->assertSame(['admin'], $this->apps('a'));
    }

    public function testAccountIsChangedWithItsRole()
    {
        $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users']), $this->record('b')]]);
        [$a, $b] = [$this->id('a'), $this->id('b')];

        foreach (['PUT', 'PATCH'] as $i => $method) {
            $tabs = [['files', 'apidocs'], ['scripts']][$i];
            $response = $this->send($method, "admin/$a", ['last_name' => $method, 'is_restricted_admin' => true, 'access_by_tabs' => $tabs]);
            $this->assertSame(200, $response->getStatusCode());
            $this->assertSame(['id' => $a], $this->content($response));
            $this->assertSame($method, AdminUser::find($a)->last_name);
            $this->assertSame([['admin', 'api_docs', 'file_manager'], ['admin']][$i], $this->apps('a'));
        }

        // records by id, without an email
        $response = $this->send('PATCH', 'admin', ['resource' => [
            ['id' => $a, 'is_restricted_admin' => true, 'access_by_tabs' => ['users']],
            ['id' => $b, 'is_restricted_admin' => true, 'access_by_tabs' => ['files']],
        ]]);
        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame(['resource' => [['id' => $a], ['id' => $b]]], $this->content($response));
        $this->assertContains('users', RestrictedAdmin::getAccessibleTabsByRoleId($this->roleId('a')));
        $this->assertNotContains('scripts', RestrictedAdmin::getAccessibleTabsByRoleId($this->roleId('a')));
        $this->assertSame(['admin', 'file_manager'], $this->apps('b'));

        // one record for several ids
        $response = $this->send('PATCH', 'admin', ['resource' => [['is_restricted_admin' => true, 'access_by_tabs' => ['scripts']]]], ['ids' => "$a,$b"]);
        $this->assertSame(200, $response->getStatusCode());
        $this->assertContains('scripts', RestrictedAdmin::getAccessibleTabsByRoleId($this->roleId('a')));
        $this->assertContains('scripts', RestrictedAdmin::getAccessibleTabsByRoleId($this->roleId('b')));

        // a record that does not mention the restriction leaves it as it is
        $this->send('PATCH', 'admin', ['resource' => [
            ['id' => $a, 'last_name' => 'Same'],
            ['id' => $b, 'is_restricted_admin' => true, 'access_by_tabs' => ['users']],
        ]]);
        $this->assertContains('scripts', RestrictedAdmin::getAccessibleTabsByRoleId($this->roleId('a')));

        // all tabs: no role
        $response = $this->send('PATCH', "admin/$a", ['is_restricted_admin' => true, 'access_by_tabs' => self::TABS]);
        $this->assertSame(200, $response->getStatusCode());
        $this->assertNull($this->roleId('a'));
        $this->assertSame(0, Role::whereName($this->email('a') . "'s role")->count());
        $this->assertNull(UserAppRole::getRoleIdByAppIdAndUserId($this->app('admin'), $a));
    }

    /** The record of system/admin/{id} may be in the resource wrapper. */
    public function testRoleIsSavedFromAWrappedRecord()
    {
        $a = $this->admin('a')->id;
        $response = $this->send('PATCH', "admin/$a", ['resource' => [$this->restricted('a', ['users'])]]);

        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame(['admin'], $this->apps('a'));
    }

    public function testRoleStaysWithTheAccountWhenItsEmailChanges()
    {
        $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users'])]]);
        [$a, $role] = [$this->id('a'), $this->roleId('a')];

        $response = $this->send('PATCH', "admin/$a", ['email' => $this->email('b'), 'is_restricted_admin' => true, 'access_by_tabs' => ['users', 'files']]);
        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame($role, $this->roleId('b'));
        $this->assertSame(['admin', 'file_manager'], $this->apps('b'));

        $this->send('PATCH', "admin/$a", ['is_restricted_admin' => true, 'access_by_tabs' => self::TABS]);
        $this->assertNull($this->roleId('b'));
    }

    public function testRoleOfAnotherAdminIsNotChanged()
    {
        $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users']), $this->record('b')]]);
        [$b, $role] = [$this->id('b'), $this->roleId('a')];
        UserAppRole::create(['user_id' => $b, 'app_id' => $this->app('admin'), 'role_id' => $role]);
        $before = $this->stored();

        foreach ([['files'], self::TABS] as $tabs) {
            $this->send('PATCH', "admin/$b", ['is_restricted_admin' => true, 'access_by_tabs' => $tabs]);
            $after = $this->stored();
            unset($before['user'], $after['user']);
            $this->assertSame($before, $after);
        }
    }

    public function testRoleOfAnAdminWithANewEmailIsNotGivenToTheNextOne()
    {
        $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users'])]]);
        AdminUser::updateById($this->id('a'), ['email' => $this->email('b'), 'username' => $this->email('b')]);
        $a = $this->admin('a')->id;
        $before = $this->stored();

        $response = $this->send('PATCH', "admin/$a", ['is_restricted_admin' => true, 'access_by_tabs' => ['files']]);
        $this->assertSame(400, $response->getStatusCode());
        $this->assertStringContainsString('already a role named', $this->content($response)['error']['message']);
        $this->assertSame($before, $this->stored());
    }

    public function testRoleOfAnotherAppIsNotChanged()
    {
        $b = $this->admin('b')->id;
        $role = Role::create(['name' => $this->email('a') . "'s role", 'is_active' => 1])->id;
        $app = App::create(['name' => 'other-save', 'is_active' => true, 'type' => 0])->id;
        UserAppRole::create(['user_id' => $b, 'app_id' => $app, 'role_id' => $role]);

        $response = $this->send('PATCH', "admin/$b", ['is_restricted_admin' => true, 'access_by_tabs' => ['files']]);
        App::whereId($app)->delete();

        $this->assertSame(200, $response->getStatusCode());
        $this->assertNotSame($role, $this->roleId('b'));
        $this->assertSame(0, RoleServiceAccess::whereRoleId($role)->count());
    }

    /** Earlier versions kept the role when an account was deleted. */
    public function testRoleOfAnEarlierAccountGetsTheAccessThatIsAskedFor()
    {
        $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users'])]]);
        $role = $this->roleId('a');
        $this->deleteAccountOnly('a');
        $a = $this->admin('a')->id;

        $response = $this->send('PATCH', "admin/$a", ['is_restricted_admin' => true, 'access_by_tabs' => ['files']]);
        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame($role, $this->roleId('a'));
        $tabs = RestrictedAdmin::getAccessibleTabsByRoleId($role);
        $this->assertContains('files', $tabs);
        $this->assertNotContains('users', $tabs);
    }

    /** Of two changes of one account at the same time the second one starts from what the first one stored. */
    public function testAccountIsLockedBeforeItsRoleIsRead()
    {
        $a = $this->admin('a')->id;
        $queries = [];
        \DB::listen(function ($query) use (&$queries) {
            if (\DB::transactionLevel() > 0) {
                $queries[] = $query->sql;
            }
        });
        $this->send('PATCH', "admin/$a", ['is_restricted_admin' => true, 'access_by_tabs' => ['users']]);

        $this->assertSame(AdminUser::whereKey($a)->lockForUpdate()->select('id')->limit(1)->toSql(), $queries[0]);
    }

    public function testRoleLeftByAnEarlierAccountIsReplaced()
    {
        $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['config']), $this->restricted('b', ['users'])]]);
        $old = $this->roleId('a');
        RoleServiceAccess::create(['role_id' => $old, 'service_id' => ServiceManager::getServiceIdByName('db'), 'component' => '_table/*', 'verb_mask' => 1, 'requestor_mask' => 3]);
        \DB::table('lookup')->insert(['role_id' => $old, 'name' => 'added', 'value' => 'x']);
        $this->deleteAccountOnly('a');
        $this->assertTrue(Role::whereKey($old)->exists());

        $response = $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users'])]]);

        $this->assertSame(201, $response->getStatusCode());
        $this->assertSame(['admin'], $this->apps('a'));
        $this->assertSame([$this->roleId('a')], Role::whereName($this->email('a') . "'s role")->pluck('id')->all());
        $this->assertSame($this->accesses('b'), $this->accesses('a'));
        $this->assertFalse(RoleLookup::whereRoleId($this->roleId('a'))->exists());
        $this->assertFalse(Role::whereKey($old)->exists());
        $this->assertSame(0, RoleServiceAccess::whereRoleId($old)->count());
    }

    public function testNothingIsCreatedWhenTheRoleIsUsedElsewhere()
    {
        $role = Role::create(['name' => $this->email('a') . "'s role", 'is_active' => 1]);
        $app = App::create(['name' => 'key-save', 'is_active' => true, 'type' => 0, 'role_id' => $role->id]);
        $before = $this->stored();
        $response = $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users'])]]);
        $error = $this->content($response)['error'];
        $keyRole = $app->fresh()->role_id;
        $app->delete();

        $this->assertSame(400, $response->getStatusCode());
        $this->assertSame([0], $error['context']['error']);
        $this->assertSame(
            "There is already a role named '$role->name'. It is used elsewhere. Rename it first.",
            html_entity_decode($error['context']['resource'][0]['message'], ENT_QUOTES)
        );
        $this->assertSame($before, $this->stored());
        $this->assertSame($role->id, $keyRole);
    }

    /** The account that has the role is named, and the name with which both accounts can be saved. */
    public function testNothingIsCreatedWhenAnotherAccountHasTheRole()
    {
        $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users'])]]);
        [$b, $role] = [$this->id('a'), $this->roleId('a')];
        AdminUser::updateById($b, ['email' => $this->email('b'), 'username' => $this->email('b')]);
        $before = $this->stored();
        $response = $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['files'])]]);

        $this->assertSame(400, $response->getStatusCode());
        $name = $this->email('b') . "'s role";
        $this->assertSame(
            "There is already a role named '{$this->email('a')}'s role'. The account '{$this->email('b')}' has it. Rename the role to '$name' first.",
            html_entity_decode($this->content($response)['error']['context']['resource'][0]['message'], ENT_QUOTES)
        );
        $this->assertSame($before, $this->stored());

        Role::updateById($role, ['name' => $name]);
        $this->assertSame(201, $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['files'])]])->getStatusCode());
        $this->assertSame(['admin', 'file_manager'], $this->apps('a'));
        $response = $this->send('PATCH', "admin/$b", ['is_restricted_admin' => true, 'access_by_tabs' => ['scripts']]);
        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame($role, $this->roleId('b'));
    }

    /**
     * @return array[] access_by_tabs with all tabs. Roles has nothing that Apps and Users do not have.
     */
    public static function allTabs()
    {
        return [
            'all names'                  => [self::TABS],
            'other order'                => [array_reverse(self::TABS)],
            'without roles'              => [self::withoutTab('roles')],
            'without roles, other order' => [array_reverse(self::withoutTab('roles'))],
        ];
    }

    #[DataProvider('allTabs')]
    public function testRestrictionIsRemoved($tabs)
    {
        $names = ['a', 'b', 'c', 'd', 'e'];
        $this->send('POST', 'admin', ['resource' => array_map(function ($name) {
            return $this->restricted($name, ['users', 'files', 'apidocs']);
        }, $names)]);
        [$a, $b, $c, $d, $e] = array_map([$this, 'id'], $names);
        $role = $this->roleId('a');
        $this->assertSame($role, UserAppRole::getRoleIdByAppIdAndUserId($this->app('file_manager'), $a));
        $settings = ['last_name' => 'Changed', 'is_restricted_admin' => false, 'access_by_tabs' => $tabs];

        $requests = [
            ['PUT', "admin/$a", $settings, []],
            ['PATCH', "admin/$b", ['resource' => [$settings]], []],
            ['PATCH', 'admin', ['resource' => [['id' => $c] + $settings]], []],
            ['PATCH', 'admin', ['resource' => [$settings]], ['ids' => "$d,$e"]],
        ];
        foreach ($requests as [$method, $resource, $payload, $query]) {
            $response = $this->send($method, $resource, $payload, $query);
            $this->assertSame(200, $response->getStatusCode(), "$method $resource");
        }

        foreach (['a', 'c', 'd', 'e'] as $name) {
            $this->assertSame('Changed', AdminUser::find($this->id($name))->last_name);
        }
        $this->assertSame(0, UserAppRole::whereIn('user_id', [$a, $b, $c, $d, $e])->count());
        $this->assertSame(0, Role::where('name', 'like', '%-save@dreamfactory.com%')->count());
        $this->assertSame(0, RoleServiceAccess::whereRoleId($role)->count());
        foreach (['admin', 'api_docs', 'file_manager'] as $app) {
            $this->assertNull(UserAppRole::getRoleIdByAppIdAndUserId($this->app($app), $a));
        }
    }

    /**
     * @return array[] settings with which the role stays as it is
     */
    public static function settingsWithoutEffect()
    {
        return [
            'false alone'               => [['is_restricted_admin' => false]],
            'false without tabs'        => [['is_restricted_admin' => false, 'access_by_tabs' => []]],
            'false and null'            => [['is_restricted_admin' => false, 'access_by_tabs' => null]],
            'false and the same tabs'   => [['is_restricted_admin' => false, 'access_by_tabs' => ['users']]],
            'false and other tabs'      => [['is_restricted_admin' => false, 'access_by_tabs' => ['files', 'apps']]],
            'false and all but one tab' => [['is_restricted_admin' => false, 'access_by_tabs' => self::withoutTab('scheduler')]],
            'false without apps, users' => [['is_restricted_admin' => false, 'access_by_tabs' => array_values(array_diff(self::TABS, ['apps', 'users']))]],
            'all tabs alone'            => [['access_by_tabs' => self::TABS]],
            'null and all tabs'         => [['is_restricted_admin' => null, 'access_by_tabs' => self::TABS]],
        ];
    }

    #[DataProvider('settingsWithoutEffect')]
    public function testRoleStaysWithOtherSettings($settings)
    {
        $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users', 'files'])]]);
        $a = $this->id('a');
        $before = $this->storedRoles();

        $requests = [
            'One'  => ["admin/$a", $settings + ['last_name' => 'One']],
            'List' => ['admin', ['resource' => [$settings + ['id' => $a, 'last_name' => 'List']]]],
        ];
        foreach ($requests as $name => [$resource, $payload]) {
            $this->assertSame(200, $this->send('PATCH', $resource, $payload)->getStatusCode());
            $this->assertSame($name, AdminUser::find($a)->last_name);
            $this->assertSame($before, $this->storedRoles());
        }
    }

    /** A change of the name alone comes with the same settings. */
    public function testRoleWithAllTabsStays()
    {
        $this->send('POST', 'admin', ['resource' => [$this->restricted('a', self::withoutTab('roles'))]]);
        $before = $this->storedRoles();
        $this->assertNotNull($this->roleId('a'));

        foreach ([self::TABS, self::withoutTab('roles')] as $tabs) {
            $response = $this->send('PATCH', 'admin/' . $this->id('a'), ['last_name' => 'Changed', 'is_restricted_admin' => false, 'access_by_tabs' => $tabs]);
            $this->assertSame(200, $response->getStatusCode());
            $this->assertSame($before, $this->storedRoles());
        }
    }

    public function testRoleWithTrueStays()
    {
        $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users'])]]);
        $role = $this->roleId('a');

        foreach ([self::withoutTab('roles'), array_reverse(self::TABS)] as $tabs) {
            $response = $this->send('PATCH', 'admin/' . $this->id('a'), ['is_restricted_admin' => true, 'access_by_tabs' => $tabs]);
            $this->assertSame(200, $response->getStatusCode());
            $this->assertSame($role, $this->roleId('a'));
            $this->assertSame(self::TABS, RestrictedAdmin::getAccessibleTabsByRoleId($role));
        }
    }

    public function testNothingToRemoveWithoutARoleInTheAdminApp()
    {
        [$a, $b] = [$this->admin('a')->id, $this->admin('b')->id];
        $role = Role::create(['name' => $this->email('b') . "'s role", 'is_active' => 1])->id;
        UserAppRole::create(['user_id' => $b, 'app_id' => $this->app('file_manager'), 'role_id' => $role]);
        $before = $this->storedRoles();

        foreach ([$a, $b] as $id) {
            $response = $this->send('PATCH', "admin/$id", ['last_name' => 'Changed', 'is_restricted_admin' => false, 'access_by_tabs' => self::TABS]);
            $this->assertSame(200, $response->getStatusCode());
            $this->assertSame('Changed', AdminUser::find($id)->last_name);
        }
        $this->assertSame($before, $this->storedRoles());
    }

    /** Nobody has a role in the admin app when it was removed from the server. */
    public function testAccountIsSavedAndDeletedWithoutTheAdminApp()
    {
        $a = $this->admin('a')->id;
        \DB::beginTransaction();
        try {
            App::whereName('admin')->delete();
            $before = $this->storedRoles();

            $response = $this->send('PATCH', "admin/$a", ['last_name' => 'Changed', 'is_restricted_admin' => false, 'access_by_tabs' => self::TABS]);
            $this->assertSame(200, $response->getStatusCode());
            $this->assertSame('Changed', AdminUser::find($a)->last_name);
            $this->assertSame(200, $this->send('DELETE', "admin/$a", [])->getStatusCode());
            $this->assertNull($this->id('a'));
            $this->assertSame($before, $this->storedRoles());
        } finally {
            \DB::rollBack();
        }
    }

    /**
     * @return array[] what makes a role not the account's own
     */
    public static function rolesOfOthers()
    {
        return ['another admin' => ['admin'], 'a user with a key' => ['user'], 'a key' => ['key'], 'a name of its own' => ['name']];
    }

    #[DataProvider('rolesOfOthers')]
    public function testOnlyTheLinksOfTheAccountAreRemovedFromARoleOfOthers($user)
    {
        \DB::beginTransaction();
        try {
            $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users', 'files', 'apidocs']), $this->record('b')]]);
            [$a, $role] = [$this->id('a'), $this->roleId('a')];
            $this->useRole($user, $role);
            $app = App::create(['name' => 'other-save', 'is_active' => true, 'type' => 0])->id;
            UserAppRole::create(['user_id' => $a, 'app_id' => $app, 'role_id' => $role]);
            $before = $this->storedRoles();

            $response = $this->send('PATCH', "admin/$a", ['last_name' => 'Changed', 'is_restricted_admin' => false, 'access_by_tabs' => self::withoutTab('roles')]);

            $this->assertSame(200, $response->getStatusCode());
            $this->assertSame('Changed', AdminUser::find($a)->last_name);
            $this->assertSame([$app], UserAppRole::whereUserId($a)->pluck('app_id')->all());
            $before['user_to_app_to_role'] = array_values(array_filter($before['user_to_app_to_role'], function ($link) use ($a, $app) {
                return $link['user_id'] != $a || $link['app_id'] == $app;
            }));
            $this->assertSame($before, $this->storedRoles());
        } finally {
            \DB::rollBack();
        }
    }

    public function testRoleOfOthersStaysWithTrueAndAllTabs()
    {
        foreach (['admin', 'user', 'key'] as $user) {
            \DB::beginTransaction();
            try {
                $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users', 'files']), $this->record('b')]]);
                [$a, $role] = [$this->id('a'), $this->roleId('a')];
                $this->useRole($user, $role);
                $before = $this->storedRoles();

                $response = $this->send('PATCH', "admin/$a", ['is_restricted_admin' => true, 'access_by_tabs' => self::TABS]);

                $this->assertSame(200, $response->getStatusCode());
                $this->assertFalse(UserAppRole::whereUserId($a)->exists(), $user);
                $before['user_to_app_to_role'] = array_values(array_filter($before['user_to_app_to_role'], fn($link) => $link['user_id'] != $a));
                $this->assertSame($before, $this->storedRoles(), $user);
            } finally {
                \DB::rollBack();
            }
        }
    }

    public function testRestrictionOfSeveralAccountsIsRemoved()
    {
        $free = ['is_restricted_admin' => false, 'access_by_tabs' => self::withoutTab('roles')];
        $create = function () {
            User::where('email', 'like', '_-save@dreamfactory.com')->delete();
            Role::where('name', 'like', '_-save@dreamfactory.com%')->delete();
            $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users']), $this->restricted('b', ['files']), $this->restricted('c', ['users'])]]);

            return $this->stored();
        };
        $records = function () use ($free) {
            return ['resource' => [
                ['id' => $this->id('a')] + $free,
                ['id' => $this->id('b'), 'email' => $this->email('c')] + $free, // taken
                ['id' => $this->id('c')] + $free,
            ]];
        };

        $create();
        $response = $this->send('PATCH', 'admin', $records());
        $this->assertSame([1], $this->content($response)['error']['context']['error']);
        $this->assertSame([true, false, false], [null === $this->roleId('a'), null === $this->roleId('b'), null === $this->roleId('c')]);

        $create();
        $response = $this->send('PATCH', 'admin', $records(), ['continue' => true]);
        $this->assertSame([1], $this->content($response)['error']['context']['error']);
        $this->assertSame([true, false, true], [null === $this->roleId('a'), null === $this->roleId('b'), null === $this->roleId('c')]);

        $before = $create();
        $role = $this->roleId('a');
        $response = $this->send('PATCH', 'admin', $records(), ['rollback' => true]);
        $this->assertSame(400, $response->getStatusCode());
        $this->assertSame($before, $this->stored());
        $this->assertSame($role, UserAppRole::getRoleIdByAppIdAndUserId($this->app('admin'), $this->id('a')));
        $this->assertCount(7, Role::getCachedInfo($role, 'role_service_access_by_role_id'));
    }

    public function testRestrictionStaysWhenTheRoleCannotBeDeleted()
    {
        $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users'])]]);
        $before = $this->stored();
        $this->refuseToDeleteRoles();
        $response = $this->send('PATCH', 'admin/' . $this->id('a'), ['last_name' => 'Changed', 'is_restricted_admin' => false, 'access_by_tabs' => self::TABS]);

        $this->assertGreaterThanOrEqual(400, $response->getStatusCode());
        $this->assertStringContainsString('role refused', json_encode($this->content($response)));
        $this->assertSame($before, $this->stored());
    }

    public function testOnlyRootRemovesARestriction()
    {
        $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users']), $this->restricted('b', ['files'])]]);
        $this->signInWithoutRoot('b');
        $before = $this->stored();

        foreach (['a', 'b'] as $name) {
            $request = ['PATCH', 'admin/' . $this->id($name), ['is_restricted_admin' => false, 'access_by_tabs' => self::TABS]];
            $this->assertSame(403, $this->send(...$request)->getStatusCode());
            $this->assertFalse($this->reached);
            $this->assertGreaterThanOrEqual(400, $this->callResource(...$request)->getStatusCode());
            $this->assertSame($before, $this->stored());
        }
    }

    public function testRoleIsDeletedWithTheAccount()
    {
        $names = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'];
        $this->send('POST', 'admin', ['resource' => array_map(function ($name) {
            return $this->restricted($name, ['users', 'files']);
        }, $names)]);
        $ids = array_combine($names, array_map([$this, 'id'], $names));
        $roles = array_map([$this, 'roleId'], $names);
        \DB::table('lookup')->insert(['role_id' => $roles[0], 'name' => 'added', 'value' => 'x']);
        $this->assertSame($roles[0], UserAppRole::getRoleIdByAppIdAndUserId($this->app('admin'), $ids['a']));

        $requests = [
            ['admin/' . $ids['a'], [], []],
            ['admin', [], ['ids' => $ids['b'] . ',' . $ids['c']]],
            ['admin', ['resource' => [['id' => $ids['d']]]], []],
            ['admin', [], ['filter' => "email='{$this->email('e')}'"]],
            ['user/' . $ids['f'], [], ['admin' => true]],
        ];
        foreach ($requests as [$resource, $payload, $query]) {
            $response = $this->send('DELETE', $resource, $payload, $query);
            $this->assertSame(200, $response->getStatusCode(), $resource . json_encode($query));
        }
        AdminUser::find($ids['g'])->delete();
        User::find($ids['h'])->delete();

        $this->assertSame(0, User::whereIn('id', $ids)->count());
        $this->assertSame(0, Role::whereIn('id', $roles)->count());
        $this->assertSame(0, RoleServiceAccess::whereIn('role_id', $roles)->count());
        $this->assertSame(0, RoleLookup::whereIn('role_id', $roles)->count());
        $this->assertSame(0, UserAppRole::whereIn('role_id', $roles)->count());
        $this->assertNull(UserAppRole::getRoleIdByAppIdAndUserId($this->app('admin'), $ids['a']));
    }

    #[DataProvider('rolesOfOthers')]
    public function testRoleOfOthersStaysWhenTheAccountIsDeleted($user)
    {
        \DB::beginTransaction();
        try {
            $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users', 'files']), $this->record('b')]]);
            [$a, $role] = [$this->id('a'), $this->roleId('a')];
            $this->useRole($user, $role);
            $before = $this->storedRoles();

            $this->assertSame(200, $this->send('DELETE', "admin/$a", [])->getStatusCode());

            $this->assertNull($this->id('a'));
            $before['user_to_app_to_role'] = array_values(array_filter($before['user_to_app_to_role'], function ($link) use ($a) {
                return $link['user_id'] != $a;
            }));
            $this->assertSame($before, $this->storedRoles());
        } finally {
            \DB::rollBack();
        }
    }

    /** Every column that refers to a role, as far as its package is there. */
    public function testRoleStaysWhenAnythingRefersToIt()
    {
        $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users'])]]);
        [$a, $role] = [$this->id('a'), $this->roleId('a')];
        $uses = [
            ['limits', ['role_id' => $role]],
            ['ai_chat_config', ['ai_role_id' => $role]],
            ['ai_budget', ['dimension_type' => 'role', 'dimension_id' => $role]],
            ['ai_connection_config', ['allowed_roles' => json_encode([$role + 1, $role])]],
            ['ai_connection_config', ['allowed_roles' => json_encode([(string)$role])]],
            ['dm_caller_column', ['who' => "role:$role"]],
            ['dm_caller_column', ['who' => "role:$role:ai"]],
        ];
        foreach (\Schema::getTableListing(\Schema::getCurrentSchemaName(), false) as $table) {
            foreach (\Schema::getForeignKeys($table) as $key) {
                if ('role' === $key['foreign_table'] && !in_array($table, ['role_service_access', 'lookup', 'user_to_app_to_role'])) {
                    $uses[] = [$table, [$key['columns'][0] => $role] + ('dm_role_access' === $table ? ['enabled' => true] : [])];
                }
            }
        }
        $others = [
            ['dm_role_access', ['role_id' => $role]], // every setting is off
            ['ai_budget', ['dimension_type' => 'user', 'dimension_id' => $role]],
            ['ai_connection_config', ['allowed_roles' => json_encode([$role + 1])]],
            ['ai_usage_log', ['role_id' => $role]],
            ['mcp_request_log', ['role_id' => $role]],
        ];
        $this->assertContains(['app', ['role_id' => $role]], $uses);

        foreach ([[$uses, true], [$others, false]] as [$rows, $stays]) {
            foreach ($rows as [$table, $values]) {
                if (!\Schema::hasTable($table)) {
                    continue;
                }
                \DB::beginTransaction();
                try {
                    $this->insertRow($table, $values);
                    AdminUser::find($a)->delete();
                    $this->assertNull($this->id('a'));
                    $this->assertSame($stays, Role::whereKey($role)->exists(), $table . json_encode($values));
                } finally {
                    \DB::rollBack();
                }
            }
        }
    }

    public function testRoleOfAnOrdinaryUserStaysWhenTheUserIsDeleted()
    {
        $user = User::create($this->record('a'));
        $role = Role::create(['name' => $this->email('a') . "'s role", 'is_active' => 1])->id;
        UserAppRole::create(['user_id' => $user->id, 'app_id' => $this->app('admin'), 'role_id' => $role]);

        $this->assertSame(200, $this->send('DELETE', "user/$user->id", [])->getStatusCode());
        $this->assertNull($this->id('a'));
        $this->assertTrue(Role::whereKey($role)->exists());
    }

    public function testSeveralAccountsAreDeletedWithTheirRoles()
    {
        $create = function () {
            User::where('email', 'like', '_-save@dreamfactory.com')->delete();
            Role::where('name', 'like', '_-save@dreamfactory.com%')->delete();
            $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users']), $this->restricted('b', ['users'])]]);

            return $this->stored();
        };
        $delete = function (array $query) {
            // there is no such account between the two
            $ids = implode(',', [$this->id('a'), User::max('id') + 1, $this->id('b')]);
            $response = $this->send('DELETE', 'admin', [], ['ids' => $ids] + $query);
            $this->assertGreaterThanOrEqual(400, $response->getStatusCode());
            $this->assertSame([1], $this->content($response)['error']['context']['error']);
        };
        $roles = function () {
            return Role::where('name', 'like', '%-save@dreamfactory.com%')->pluck('name')->all();
        };

        $create();
        $delete([]);
        $this->assertNull($this->id('a'));
        $this->assertNotNull($this->roleId('b'));
        $this->assertSame([$this->email('b') . "'s role"], $roles());

        $create();
        $delete(['continue' => true]);
        $this->assertNull($this->id('a'));
        $this->assertNull($this->id('b'));
        $this->assertSame([], $roles());

        $before = $create();
        $delete(['rollback' => true]);
        $this->assertSame($before, $this->stored());
        $this->assertSame($this->roleId('a'), UserAppRole::getRoleIdByAppIdAndUserId($this->app('admin'), $this->id('a')));
    }

    /** An account and its role are deleted together, or neither of them. */
    public function testNothingIsDeletedWhenAPartCannotBeDeleted()
    {
        $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users'])]]);
        $before = $this->stored();
        $refused = AdminUser::class;
        \Event::listen('eloquent.deleted: ' . AdminUser::class, function () use (&$refused) {
            if (AdminUser::class === $refused) {
                throw new \RuntimeException('account refused');
            }
        });
        $response = $this->send('DELETE', 'admin/' . $this->id('a'), []);
        $this->assertStringContainsString('account refused', json_encode($this->content($response)));
        $this->assertSame($before, $this->stored());

        $refused = Role::class;
        $this->refuseToDeleteRoles();
        $response = $this->send('DELETE', 'admin/' . $this->id('a'), []);
        $this->assertGreaterThanOrEqual(400, $response->getStatusCode());
        $this->assertStringContainsString('role refused', json_encode($this->content($response)));
        $this->assertSame($before, $this->stored());
    }

    public function testOnlyRootDeletesAnAccountWithItsRole()
    {
        $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users']), $this->record('b')]]);
        $this->signInWithoutRoot('b');
        $before = $this->stored();

        foreach (['admin/' . $this->id('a') => [], 'admin' => ['ids' => $this->id('a')], 'user/' . $this->id('a') => ['admin' => true]] as $resource => $query) {
            $this->assertSame(403, $this->send('DELETE', $resource, [], $query)->getStatusCode());
            $this->assertFalse($this->reached);
            $this->assertGreaterThanOrEqual(400, $this->callResource('DELETE', $resource, [], $query)->getStatusCode());
            $this->assertSame($before, $this->stored());
        }
    }

    /** The change log of the system API has one entry for the account and one for the role. */
    public function testChangeLogHasTheAccountAndTheRole()
    {
        if (!class_exists(ChangeLog::class)) {
            $this->markTestSkipped('df-system without a change log');
        }
        $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users', 'files']), $this->restricted('b', ['users'])]]);
        [$a, $b, $roleA, $roleB] = [$this->id('a'), $this->id('b'), $this->roleId('a'), $this->roleId('b')];
        ChangeLog::flush();
        $last = \DB::table(ChangeLog::TABLE)->max('id');

        $this->send('PATCH', "admin/$a", ['is_restricted_admin' => false, 'access_by_tabs' => self::TABS]);
        $this->send('DELETE', "admin/$b", []);
        ChangeLog::flush();

        $this->assertEqualsCanonicalizing(
            [['admin', $a, 'changed'], ['role', $roleA, 'deleted'], ['admin', $b, 'deleted'], ['role', $roleB, 'deleted']],
            \DB::table(ChangeLog::TABLE)->where('id', '>', $last)->get()->map(function ($entry) {
                return [$entry->record_type, (int)$entry->record_id, $entry->action];
            })->all()
        );
    }

    public function testNothingIsStoredWhenTheRoleCannotBeSaved()
    {
        $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users']), $this->record('b')]]);
        [$a, $b] = [$this->id('a'), $this->id('b')];
        $before = $this->stored();
        $change = ['last_name' => 'Changed', 'is_restricted_admin' => true, 'access_by_tabs' => ['apidocs', 'files']];
        $this->refuseLinkTo('file_manager');

        $requests = [
            ['POST', 'admin', ['resource' => [$this->restricted('new', ['apidocs', 'files'])]]],
            ['PATCH', "admin/$a", $change],
            ['PUT', "admin/$b", $change],
            ['PATCH', 'admin', ['resource' => [['id' => $a] + $change]]],
        ];
        foreach ($requests as [$method, $resource, $payload]) {
            $response = $this->send($method, $resource, $payload);
            $this->assertTrue($this->reached);
            $this->assertGreaterThanOrEqual(400, $response->getStatusCode());
            $this->assertStringContainsString('link refused', json_encode($this->content($response)));
            $this->assertSame($before, $this->stored(), "$method $resource");
            // SQLite gives the id of the account that was not kept to the next one
            $this->assertNull(UserAppRole::getRoleIdByAppIdAndUserId($this->app('admin'), max($a, $b) + 1));
            $this->assertSame($this->roleId('a'), UserAppRole::getRoleIdByAppIdAndUserId($this->app('admin'), $a));
            $this->assertNull(UserAppRole::getRoleIdByAppIdAndUserId($this->app('api_docs'), $a));
            $this->assertNull(UserAppRole::getRoleIdByAppIdAndUserId($this->app('admin'), $b));
            $this->assertCount(7, Role::getCachedInfo($this->roleId('a'), 'role_service_access_by_role_id'));
            $this->assertNotSame('Changed', User::getCachedInfo($a, 'last_name'));
        }
    }

    /**
     * Several records: as for every other record of the system API, the first
     * error ends the request and what was saved before stays; continue goes on
     * with the next record; rollback keeps nothing.
     */
    public function testSeveralRecords()
    {
        $records = function ($set) {
            return ['resource' => [
                $this->restricted($set . '1', ['users']),
                $this->restricted($set . '2', ['files']),
                $this->restricted($set . '3', ['users']),
            ]];
        };
        $this->refuseLinkTo('file_manager');

        $stop = $this->send('POST', 'admin', $records('stop'));
        $this->assertSame(400, $stop->getStatusCode());
        $this->assertSame([1], $this->content($stop)['error']['context']['error']);
        $this->assertSame(['admin'], $this->apps('stop1'));
        $this->assertNull($this->id('stop2'));
        $this->assertNull($this->id('stop3'));

        $continue = $this->send('POST', 'admin', $records('go'), ['continue' => true]);
        $this->assertSame(400, $continue->getStatusCode());
        $context = $this->content($continue)['error']['context'];
        $this->assertSame([1], $context['error']);
        $this->assertSame(['id' => $this->id('go1')], $context['resource'][0]);
        $this->assertSame(['id' => $this->id('go3')], $context['resource'][2]);
        $this->assertSame(['admin'], $this->apps('go1'));
        $this->assertNull($this->id('go2'));
        $this->assertSame(['admin'], $this->apps('go3'));

        $before = $this->stored();
        $last = User::max('id');
        $rollback = $this->send('POST', 'admin', $records('back'), ['rollback' => true]);
        $this->assertSame(400, $rollback->getStatusCode());
        $this->assertSame($before, $this->stored());
        foreach ([1, 2] as $next) {
            $this->assertNull(UserAppRole::getRoleIdByAppIdAndUserId($this->app('admin'), $last + $next));
        }
    }

    public function testNoInvitationForAnAccountThatIsNotKept()
    {
        // no email service: an attempt to invite would answer with an error about the invitation
        $this->refuseLinkTo('admin');
        $before = $this->stored();
        $response = $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users'])]], ['send_invite' => true]);

        $this->assertStringContainsString('link refused', json_encode($this->content($response)));
        $this->assertStringNotContainsString('invite', json_encode($this->content($response)));
        $this->assertSame($before, $this->stored());
    }

    public function testNoRoleStaysWhenTheInvitationFails()
    {
        $kept = Role::create(['name' => $this->email('b') . "'s role", 'is_active' => 1]);
        $before = $this->stored();
        foreach ([$this->restricted('a', ['users']), $this->record('b')] as $record) {
            $response = $this->send('POST', 'admin', ['resource' => [$record]], ['send_invite' => true]);

            $this->assertSame(500, $response->getStatusCode());
            $this->assertStringContainsString('invite', json_encode($this->content($response)));
            $this->assertSame($before, $this->stored());
        }
        $this->assertTrue(Role::whereId($kept->id)->exists());
    }

    public function testRestrictedAdminsAreSavedWithSystemAdmin()
    {
        $before = $this->stored();
        $response = $this->send('POST', 'user', ['resource' => [$this->restricted('a', ['users']) + ['is_sys_admin' => true]]], ['admin' => true]);

        $this->assertSame(400, $response->getStatusCode());
        $this->assertStringContainsString('system/admin', $this->content($response)['error']['message']);
        $this->assertFalse($this->reached);
        $this->assertSame($before, $this->stored());
    }

    public function testAppsThatWereRemovedNeedNoLink()
    {
        \DB::beginTransaction();
        try {
            App::whereIn('name', ['api_docs', 'file_manager'])->delete();
            $response = $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users', 'files'])]]);

            $this->assertSame(201, $response->getStatusCode());
            $this->assertSame(['admin'], $this->apps('a'));
        } finally {
            \DB::rollBack();
        }
    }

    private function send($method, $resource, array $payload, array $query = [])
    {
        $url = 'http://localhost/api/v2/system/' . $resource . '?' . http_build_query($query);
        $request = Request::create($url, $method, [], [], [], ['CONTENT_TYPE' => 'application/json'], json_encode($payload));
        $this->reached = false;

        return (new HandleRestrictedAdmin())->handle($request, function () use ($method, $resource, $payload, $query) {
            $this->reached = true;

            return $this->callResource($method, $resource, $payload, $query);
        });
    }

    private function callResource($method, $resource, array $payload, array $query = [])
    {
        try {
            $response = ServiceManager::handleRequest('system', $method, $resource, $query, [], $payload, null, false);

            return ResponseFactory::sendResponse($response);
        } catch (\Exception $e) {
            return ResponseFactory::sendException($e);
        }
    }

    private function content($response)
    {
        $content = $response->getOriginalContent();

        return is_string($content) ? json_decode($content, true) : $content;
    }

    /** Saving the link between an account, its role and the given app fails. */
    private function refuseLinkTo($app)
    {
        $appId = $this->app($app);
        \Event::listen('eloquent.creating: ' . UserAppRole::class, function ($link) use ($appId) {
            if ($link->app_id === $appId) {
                throw new \RuntimeException('link refused');
            }
        });
    }

    private function refuseToDeleteRoles()
    {
        \Event::listen('eloquent.deleting: ' . Role::class, function () {
            throw new \RuntimeException('role refused');
        });
    }

    /** Rules of a web request hold for what an admin who is not root does from here on. */
    private function signInWithoutRoot($name)
    {
        $admin = AdminUser::find($this->id($name));
        AdminUser::unsetRoot($admin)->save();
        Session::setUserInfoWithJWT($admin);
        AdminUser::setConsoleCommand('queue:work');
    }

    /** The account is gone and its role is still there. */
    private function deleteAccountOnly($name)
    {
        User::whereKey($this->id($name))->toBase()->delete();
    }

    /** Give the role to somebody or something else, or another name. */
    private function useRole($user, $roleId)
    {
        if ('name' === $user) {
            Role::updateById($roleId, ['name' => 'Role-save@dreamfactory.com']);
        } elseif ('key' === $user) {
            App::create(['name' => 'key-save', 'is_active' => true, 'type' => 0, 'role_id' => $roleId]);
        } elseif ('admin' === $user) {
            UserAppRole::create(['user_id' => $this->id('b'), 'app_id' => $this->app('admin'), 'role_id' => $roleId]);
        } else {
            $app = App::create(['name' => 'key-save', 'is_active' => true, 'type' => 0])->id;
            UserAppRole::create(['user_id' => User::create($this->record('user'))->id, 'app_id' => $app, 'role_id' => $roleId]);
        }
    }

    /** Insert a row with the given values and something in every other column that needs a value. */
    private function insertRow($table, array $values)
    {
        $references = array_column(array_map(function ($key) {
            return [$key['columns'][0], $key];
        }, \Schema::getForeignKeys($table)), 1, 0);
        foreach (\Schema::getColumns($table) as $column) {
            $name = $column['name'];
            if (isset($values[$name])) {
                continue;
            }
            if (isset($references[$name])) {
                $values[$name] = \DB::table($references[$name]['foreign_table'])->min($references[$name]['foreign_columns'][0]);
            } elseif ($column['nullable'] || null !== $column['default'] || $column['auto_increment']) {
                continue;
            } elseif (preg_match('/int|bool|dec|num|float|double|real/i', $column['type_name'])) {
                $values[$name] = 1;
            } else {
                $values[$name] = preg_match('/date|time/i', $column['type_name']) ? '2026-01-01 00:00:00' : 'x';
            }
        }
        \DB::table($table)->insert($values);
    }

    private static function withoutTab($name)
    {
        return array_values(array_diff(self::TABS, [$name]));
    }

    /** What a request may change apart from the accounts. */
    private function storedRoles()
    {
        return array_diff_key($this->stored(), ['user' => 1]);
    }

    /** Everything a request for administrators may change. */
    private function stored()
    {
        $rows = [];
        foreach (['user', 'role', 'role_service_access', 'user_to_app_to_role'] as $table) {
            $rows[$table] = \DB::table($table)->orderBy('id')->get()->map(function ($row) {
                return (array)$row;
            })->all();
        }

        return $rows;
    }

    private function email($name)
    {
        return "$name-save@dreamfactory.com";
    }

    private function record($name)
    {
        return ['name' => ucfirst($name), 'first_name' => ucfirst($name), 'email' => $this->email($name), 'is_active' => true];
    }

    private function restricted($name, array $tabs)
    {
        return $this->record($name) + ['is_restricted_admin' => true, 'access_by_tabs' => $tabs];
    }

    private function admin($name)
    {
        $admin = AdminUser::create($this->record($name));
        $admin->is_sys_admin = true;
        $admin->save();

        return $admin;
    }

    private function id($name)
    {
        return User::whereEmail($this->email($name))->value('id');
    }

    private function app($name)
    {
        return App::whereName($name)->value('id');
    }

    /** Id of the role the account has in the admin app. */
    private function roleId($name)
    {
        return UserAppRole::whereUserId($this->id($name))->whereAppId($this->app('admin'))->value('role_id');
    }

    /** The accesses of the role of the account, without ids. */
    private function accesses($name)
    {
        return RoleServiceAccess::whereRoleId($this->roleId($name))->orderBy('id')
            ->get(['service_id', 'component', 'verb_mask', 'requestor_mask', 'filters', 'filter_op'])->toArray();
    }

    /** Names of the apps the account has its role in. */
    private function apps($name)
    {
        $appIds = UserAppRole::whereUserId($this->id($name))->whereRoleId($this->roleId($name))->pluck('app_id');

        return App::whereIn('id', $appIds)->orderBy('id')->pluck('name')->all();
    }
}
