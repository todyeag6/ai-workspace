<?php

declare(strict_types=1);

namespace App\Tests\Infra;

use App\Infra\MysqlBinary;
use PHPUnit\Framework\TestCase;

/**
 * Regression: a Windows mysql/mysqldump child must receive %SystemRoot%.
 *
 * proc_open() replaces the child environment wholesale. On Windows, PHP
 * resolves extension DLLs (php_curl) through %SystemRoot%; without it the
 * child dies at startup with "Unable to start curl module" (exit -2).
 * MysqlBinary builds its own environment, so it needed the same treatment
 * SafeScannerInvoker already had.
 *
 * The pure builder is tested directly: the class is final and the OS branch
 * is not reachable on the Linux CI runner.
 */
final class MysqlBinaryTest extends TestCase
{
    public function testWindowsEnvironmentSuppliesSystemRootWhenTheSourceLacksIt(): void
    {
        $env = MysqlBinary::withWindowsDefaults([], 'secret');

        self::assertSame('C:' . DIRECTORY_SEPARATOR . 'Windows', $env['SystemRoot']);
        self::assertSame('secret', $env['MYSQL_PWD']);
    }

    public function testWindowsEnvironmentPreservesAnExistingSystemRoot(): void
    {
        $env = MysqlBinary::withWindowsDefaults(
            ['SystemRoot' => 'D:' . DIRECTORY_SEPARATOR . 'Windows'],
            'secret'
        );

        self::assertSame('D:' . DIRECTORY_SEPARATOR . 'Windows', $env['SystemRoot']);
    }

    public function testWindowsEnvironmentKeepsOtherEntriesAndOverridesThePassword(): void
    {
        $env = MysqlBinary::withWindowsDefaults(
            ['SERVICE' => 'keep', 'MYSQL_PWD' => 'old'],
            'secret'
        );

        self::assertSame('keep', $env['SERVICE']);
        self::assertSame('secret', $env['MYSQL_PWD']);
    }
}
