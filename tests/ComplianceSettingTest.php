<?php

namespace DreamFactory\Core\Compliance\Tests;

use DreamFactory\Core\Compliance\Http\Middleware\HandleRestrictedAdmin;
use DreamFactory\Core\Compliance\Models\ComplianceSetting;
use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\NotFoundException;
use Illuminate\Container\Container;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

/**
 * Compliance settings storage and the non-root read rule. Plain unit tests
 * against an in-memory SQLite database: no booted application needed.
 */
class ComplianceSettingTest extends TestCase
{
    const MIGRATION = '2026_12_07_000000_create_compliance_settings_table.php';
    const NAME = ComplianceSetting::ADMINS_VISIBLE_TO_NON_ROOT;

    /** @var Capsule */
    private $capsule;

    protected function setUp(): void
    {
        parent::setUp();

        $container = new Container();
        $this->capsule = new Capsule($container);
        $this->capsule->addConnection(['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
        $this->capsule->setAsGlobal();

        $manager = $this->capsule->getDatabaseManager();
        $container->instance('db', $manager);
        $container->bind('db.schema', function () use ($manager) {
            return $manager->connection()->getSchemaBuilder();
        });
        Facade::clearResolvedInstances();
        Facade::setFacadeApplication($container);
        ComplianceSetting::reset();
    }

    protected function tearDown(): void
    {
        ComplianceSetting::reset();
        Facade::clearResolvedInstances();
        Facade::setFacadeApplication(null);
        parent::tearDown();
    }

    private function migrate(): void
    {
        $migration = require __DIR__ . '/../database/migrations/' . self::MIGRATION;
        $migration->up();
        ComplianceSetting::reset();
    }

    private function rowCount(): int
    {
        return $this->capsule->getConnection()->table('compliance_settings')->count();
    }

    public function testDefaultIsOffBeforeTheMigrationRuns()
    {
        $this->assertFalse(ComplianceSetting::get(self::NAME));
    }

    public function testDefaultIsOffWithNoRow()
    {
        $this->migrate();
        $this->assertFalse(ComplianceSetting::get(self::NAME));
        $this->assertSame(0, $this->rowCount());
    }

    public function testSetStoresOneRowAndReadsBack()
    {
        $this->migrate();
        $row = ComplianceSetting::set(self::NAME, true);
        $this->assertTrue($row['value']);
        $this->assertTrue(ComplianceSetting::get(self::NAME));

        ComplianceSetting::set(self::NAME, false);
        $this->assertFalse(ComplianceSetting::get(self::NAME));
        $this->assertSame(1, $this->rowCount());
    }

    public function testAcceptsBooleanLikeValues()
    {
        $this->migrate();
        // pairs, not keys: '1' and 1 would collapse into one array key
        $cases = [[true, true], [false, false], ['true', true], ['FALSE', false], [' True ', true],
            ['1', true], ['0', false], [1, true], [0, false]];
        foreach ($cases as [$in, $out]) {
            ComplianceSetting::set(self::NAME, !$out);
            ComplianceSetting::set(self::NAME, $in);
            $this->assertSame($out, ComplianceSetting::get(self::NAME), 'value ' . var_export($in, true));
        }
    }

    public function testRejectsOtherValues()
    {
        $this->migrate();
        foreach (['yes', '', null, [], 2] as $bad) {
            try {
                ComplianceSetting::set(self::NAME, $bad);
                $this->fail('accepted ' . var_export($bad, true));
            } catch (BadRequestException $e) {
                $this->assertStringContainsString('true or false', $e->getMessage());
            }
        }
        $this->assertSame(0, $this->rowCount());
    }

    public function testUnknownSettingIsNotFound()
    {
        $this->migrate();
        $this->expectException(NotFoundException::class);
        ComplianceSetting::set('no_such_setting', true);
    }

    public function testChangingASettingNeedsItsNameInThePath()
    {
        $resource = (new \ReflectionClass(\DreamFactory\Core\Compliance\Resources\System\ComplianceSetting::class))->newInstanceWithoutConstructor();
        $this->expectException(BadRequestException::class);
        $this->expectExceptionMessage('system/compliance_setting/{name}');
        (new \ReflectionMethod($resource, 'settingName'))->invoke($resource);
    }

    public function testRowsListEverySetting()
    {
        $this->migrate();
        $rows = ComplianceSetting::rows();
        $this->assertSame([self::NAME], array_column($rows, 'name'));
        $this->assertFalse($rows[0]['default']);
    }

    public function testMigrationRunsTwiceAndRollsBack()
    {
        $this->migrate();
        $this->migrate();
        $migration = require __DIR__ . '/../database/migrations/' . self::MIGRATION;
        $migration->down();
        $this->assertFalse($this->capsule->getConnection()->getSchemaBuilder()->hasTable('compliance_settings'));
    }

    public function testNonRootMayOnlyReadAndOnlyWhenAllowed()
    {
        $this->assertTrue(HandleRestrictedAdmin::nonRootMayRead('GET', true, true));
        $this->assertTrue(HandleRestrictedAdmin::nonRootMayRead('get', true, true));
        $this->assertFalse(HandleRestrictedAdmin::nonRootMayRead('GET', true, false), 'setting off');
        $this->assertFalse(HandleRestrictedAdmin::nonRootMayRead('GET', false, true), 'not an admin');
        foreach (['POST', 'PUT', 'PATCH', 'DELETE'] as $write) {
            $this->assertFalse(HandleRestrictedAdmin::nonRootMayRead($write, true, true), $write);
        }
    }
}
