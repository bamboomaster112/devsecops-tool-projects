# 29 · PHPStan: When a Type Bug Becomes an Auth Bypass

> A partner portal's `Auth` class passes PHPStan at level 5 without a single error. Yet three requests get in without the real password or token: a different password whose MD5 starts with `0e`, and a JSON `true` in place of a token or a role. All three are values of the wrong type winning a loose comparison. PHPStan at its top level, with the strict rules, points at exactly those lines; the fix makes the types explicit, and a baseline lets the same strictness apply to new code in a legacy project.

| | |
|---|---|
| Tools | PHPStan 2.4.0 (phar), phpstan-strict-rules 2.1.3, PHP 8.5 |
| Run | `./29-phpstan-type-auth-bypass/run.sh` |
| Builds on | Practical DevSecOps CDP 5.37 and 5.40 |
| Result | 8 checks |

## Did you know?

- In PHP, two strings that both look like numbers are compared as numbers with `==`. `"0e462097431906509019562988736854"` and `"0e830400451993494058024219903391"` both mean 0 times 10 to a power, so they are equal. These are the MD5 hashes of `240610708` and `QNKCDZO`.
- `true == "any non-empty string"` is also true, and `in_array()` uses `==` unless its third argument is `true`.
- PHPStan has levels 0 to 10 (`max`). Level 5 checks the types of arguments; levels 9 and 10 are strict about `mixed`, the type of anything decoded from JSON. `phpstan-strict-rules` adds rules such as "no loose comparison".
- `phpstan --generate-baseline` records today's errors so a project can turn on a strict level now and fail only on new problems.

## The idea

| Step | What happens |
|---|---|
| 0 | `Auth::login()`, `checkToken()` and `canAdmin()`, each taking decoded JSON |
| 1 | PHPStan level 5: 0 errors |
| 2 | Proof: `QNKCDZO` logs in as admin, `{"token": true}` passes, `{"role": true}` opens the admin pages |
| 3 | Level max: 5 errors about untyped and `mixed` values |
| 4 | Strict rules: 3 more errors, on exactly the three lines from step 2 |
| 5 | The fix: 0 errors at level max with strict rules, and the three attacks are blocked |
| 6 | A baseline for the old code: a pull request with a new loose comparison is the only error reported |

## Files

- `app/src/Auth.php`: the class as written, with `declare(strict_types=0)`, MD5 and loose comparisons.
- `app-fixed/src/Auth.php`: the fixed class.
- `proof.php`: three attacks that print `EXPLOITED` or `BLOCKED`; it runs against either file.
- `config/*.neon`: PHPStan settings for level 5, level max, strict rules, and the fixed class; `strict-autoload.php` loads the strict rules without Composer.
- `run.sh`: the seven steps. PHP runs in the `composer:2.11.4` image from lab 20. The PHPStan phar comes from its GitHub release (SHA-256 checked) and the strict rules from a pinned Git tag (commit checked), both cached in `~/.kbx/cache/phpstan`.

## Walkthrough

### Step 0: The Auth class

`login()` compares `md5($input['password']) == $user['password_md5']`. `checkToken()` compares the token from the request body with `==`. `canAdmin()` checks the role with `in_array($role, ['admin', 'owner'])`. Every input comes from `json_decode`, so it can be a string, a number, a boolean or an array.

### Step 1: Level 5

At level 5 PHPStan reports 0 errors. The parameters have no types or come from an untyped array, so there is nothing for it to disagree with.

### Step 2: Proof

The admin's real password is `240610708`. `proof.php` logs in with `QNKCDZO` instead, and it works, because both MD5 hashes are `0e` followed by digits. It sends `{"token": true}` to the partner API and `{"role": true}` to the admin check, and both pass, because `true` equals any non-empty string in a loose comparison.

### Step 3: Level max

At `level: max` PHPStan reports 5 errors: parameters with no type, an array key of type `mixed`, and `mixed` passed to `md5()`. They say where unknown input flows, but not yet what goes wrong with it.

### Step 4: Strict rules

With `phpstan-strict-rules` included, 3 more errors appear: "Loose comparison via `==` is not allowed" on lines 36 and 43, and "Call to function `in_array()` requires parameter #3 to be set" on line 49. Those are exactly the three bypasses from step 2.

### Step 5: The fix

The fixed class uses `declare(strict_types=1)`, `password_hash()` and `password_verify()`, `is_string()` before using any input, `hash_equals()` for the token, and `in_array(..., true)` for the role. PHPStan at level max with the strict rules reports 0 errors, and `proof.php` reports all three attacks as blocked.

### Step 6: A baseline for legacy code

`--generate-baseline` records the 8 known errors of the old class in `baseline.neon`. A pull request then adds `src/Coupons.php` with `$code == 'WELCOME10'`. With the baseline included, PHPStan reports only that one new error, so the team can require the strictest level for new code today and work through the old errors over time.

## Results

- 0 errors at level 5, 5 at level max, 8 with the strict rules, 0 in the fixed class.
- 3 authentication bypasses proven, all on lines the strict rules flag, and all blocked after the fix.
- A baseline that fails a pull request on 1 new error and ignores the 8 known ones.
- PHPStan JSON reports and `baseline.neon` in `out/`.

## How this makes you safer

- Type confusion, a whole class of PHP authentication bugs, is caught before it ships.
- Untrusted input is visible as `mixed`, so every place it is used without a check shows up.
- Password and token checks use the functions built for them.
- Legacy projects can adopt strict analysis without fixing everything first.

## Try this next

1. Change `checkToken()` to `strcmp($expected, $token) == 0` and send `{"token": []}`: on PHP 8 it throws a `TypeError` instead of letting you in. What does the user see?
2. Run PHPStan at levels 6 to 9 one by one and note which level adds which error.
3. Find other `0e` MD5 values and try them against the vulnerable `login()`.

## Sources

- [PHPStan rule levels](https://phpstan.org/user-guide/rule-levels) and [baseline](https://phpstan.org/user-guide/baseline).
- [phpstan-strict-rules](https://github.com/phpstan/phpstan-strict-rules).
- [PHP comparison operators](https://www.php.net/manual/en/language.operators.comparison.php) and [`hash_equals()`](https://www.php.net/manual/en/function.hash-equals.php).
- [`password_hash()`](https://www.php.net/manual/en/function.password-hash.php).
