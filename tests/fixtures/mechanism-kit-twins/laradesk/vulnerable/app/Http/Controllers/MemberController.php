<?php

namespace App\Http\Controllers;

use App\Models\Membership;
use Illuminate\Http\Request;

class MemberController extends Controller
{
    /** PATCH /me/membership: the caller edits their own profile. */
    public function updateProfile(Request $request)
    {
        $membership = $request->user()->membership;
        $membership->update($request->all());

        return $membership;
    }

    /** POST /members/{member}/promote: make a member of the caller's organization an owner. */
    public function promote(Request $request, Membership $member)
    {
        abort_unless($member->organization_id === $request->user()->membership->organization_id, 404);
        $member->update(['role' => 'owner']);

        return $member;
    }

    public function remove(Request $request, Membership $member)
    {
        $this->authorize('manage', $member->organization);
        $member->delete();

        return response()->noContent();
    }
}
