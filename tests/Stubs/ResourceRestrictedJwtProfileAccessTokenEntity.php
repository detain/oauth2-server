<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use League\OAuth2\Server\Entities\ResourceRestrictedTokenInterface;
use League\OAuth2\Server\Entities\Traits\ResourceRestrictedTokenTrait;

class ResourceRestrictedJwtProfileAccessTokenEntity extends JwtProfileAccessTokenEntity implements ResourceRestrictedTokenInterface
{
    use ResourceRestrictedTokenTrait;
}
