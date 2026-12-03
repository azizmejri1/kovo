<?php

namespace App\Policies;

use App\Models\Organization;
use App\Models\User;

class OrganizationPolicy
{
    /** Only owners of the organization may change roles or remove members. */
    public function manage(User $user, Organization $organization): bool
    {
        return $user->membership?->organization_id === $organization->id
            && $user->membership?->role === 'owner';
    }
}
