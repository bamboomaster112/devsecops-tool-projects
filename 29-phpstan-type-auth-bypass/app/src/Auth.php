<?php

declare(strict_types=0);

namespace Kbx\Portal;

/**
 * Login and authorisation for the partner portal. Users and API tokens come from the database;
 * here they are arrays so the example stays small.
 */
final class Auth
{
    /** @var array<string, array{password_md5: string, role: string}> */
    private array $users;

    /** @var array<string, string> partner name => API token */
    private array $apiTokens;

    /**
     * @param array<string, array{password_md5: string, role: string}> $users
     * @param array<string, string> $apiTokens
     */
    public function __construct(array $users, array $apiTokens)
    {
        $this->users = $users;
        $this->apiTokens = $apiTokens;
    }

    /** Form login: $input is the decoded request body. */
    public function login(array $input): bool
    {
        $user = $this->users[$input['user']] ?? null;
        if ($user === null) {
            return false;
        }
        return md5($input['password']) == $user['password_md5'];
    }

    /** Partner API: the token from the JSON body of the request. */
    public function checkToken(string $partner, $token): bool
    {
        $expected = $this->apiTokens[$partner] ?? null;
        return $expected !== null && $token == $expected;
    }

    /** Admin pages: the role claimed in a signed-in session, decoded from JSON. */
    public function canAdmin($role): bool
    {
        return in_array($role, ['admin', 'owner']);
    }
}
