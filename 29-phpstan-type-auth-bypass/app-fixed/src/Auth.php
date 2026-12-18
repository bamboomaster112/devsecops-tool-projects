<?php

declare(strict_types=1);

namespace Kbx\Portal;

/**
 * Login and authorisation for the partner portal. Users and API tokens come from the database;
 * here they are arrays so the example stays small.
 */
final class Auth
{
    /**
     * @param array<string, array{password_hash: string, role: string}> $users password_hash() values
     * @param array<string, string> $apiTokens partner name => API token
     */
    public function __construct(
        private readonly array $users,
        private readonly array $apiTokens,
    ) {
    }

    /**
     * Form login: $input is the decoded request body.
     *
     * @param array<mixed> $input
     */
    public function login(array $input): bool
    {
        $name = $input['user'] ?? null;
        $password = $input['password'] ?? null;
        if (!is_string($name) || !is_string($password)) {
            return false;
        }
        $user = $this->users[$name] ?? null;
        if ($user === null) {
            return false;
        }
        return password_verify($password, $user['password_hash']);
    }

    /** Partner API: the token from the JSON body of the request. */
    public function checkToken(string $partner, mixed $token): bool
    {
        $expected = $this->apiTokens[$partner] ?? null;
        return $expected !== null && is_string($token) && hash_equals($expected, $token);
    }

    /** Admin pages: the role claimed in a signed-in session, decoded from JSON. */
    public function canAdmin(mixed $role): bool
    {
        return is_string($role) && in_array($role, ['admin', 'owner'], true);
    }
}
