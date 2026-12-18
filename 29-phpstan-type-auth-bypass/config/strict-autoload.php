<?php
// Loads phpstan-strict-rules without Composer: its classes live under PHPStan\ in /tools/strict-rules/src.
spl_autoload_register(static function (string $class): void {
    if (str_starts_with($class, 'PHPStan\\')) {
        $file = '/tools/strict-rules/src/' . str_replace('\\', '/', substr($class, 8)) . '.php';
        if (is_file($file)) {
            require $file;
        }
    }
});
