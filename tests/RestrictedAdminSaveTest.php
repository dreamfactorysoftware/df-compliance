<?php

namespace DreamFactory\Core\Testing;

use DreamFactory\Core\Compliance\Components\RestrictedAdmin;
use DreamFactory\Core\Compliance\Http\Middleware\HandleRestrictedAdmin;
use DreamFactory\Core\Compliance\Models\AdminUser;
use DreamFactory\Core\Models\App;
use DreamFactory\Core\Models\Role;
use DreamFactory\Core\Models\RoleServiceAccess;
use DreamFactory\Core\Models\User;
use DreamFactory\Core\Models\UserAppRole;
use DreamFactory\Core\Utility\ResponseFactory;
use DreamFactory\Core\Utility\Session;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use PHPUnit\Framework\Attributes\DataProvider;
use ServiceManager;

/**
 * Saving restricted admins with system/admin: what is accepted in
 * access_by_tabs, and that an account and its role are saved together.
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

    /** The role stays when an account is deleted. */
    public function testRoleOfAnEarlierAccountGetsTheAccessThatIsAskedFor()
    {
        $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users'])]]);
        $role = $this->roleId('a');
        AdminUser::deleteById($this->id('a'));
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

    public function testNothingIsCreatedWhenTheRoleNameIsTaken()
    {
        $taken = Role::create(['name' => $this->email('a') . "'s role", 'description' => 'mine', 'is_active' => 1]);
        $before = $this->stored();
        $response = $this->send('POST', 'admin', ['resource' => [$this->restricted('a', ['users'])]]);
        $error = $this->content($response)['error'];

        $this->assertSame(400, $response->getStatusCode());
        $this->assertSame([0], $error['context']['error']);
        $this->assertStringContainsString($taken->name, $error['context']['resource'][0]['message']);
        $this->assertSame($before, $this->stored());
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

    /** Names of the apps the account has its role in. */
    private function apps($name)
    {
        $appIds = UserAppRole::whereUserId($this->id($name))->whereRoleId($this->roleId($name))->pluck('app_id');

        return App::whereIn('id', $appIds)->orderBy('id')->pluck('name')->all();
    }
}
