<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Settings the root administrator can change at runtime (system/compliance_setting).
 * No rows are seeded: a missing row means the setting's default.
 */
return new class extends Migration
{
    public function up(): void
    {
        if (!Schema::hasTable('compliance_settings')) {
            Schema::create('compliance_settings', function (Blueprint $t) {
                $t->increments('id');
                $t->string('name', 64)->unique();
                $t->text('value');
                $t->timestamp('created_date')->nullable();
                $t->timestamp('last_modified_date')->nullable();
                $t->unsignedInteger('created_by_id')->nullable();
                $t->unsignedInteger('last_modified_by_id')->nullable();
            });
        }
    }

    public function down(): void
    {
        Schema::dropIfExists('compliance_settings');
    }
};
