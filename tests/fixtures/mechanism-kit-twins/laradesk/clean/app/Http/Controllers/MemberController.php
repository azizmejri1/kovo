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
        $membership->update($request->validate(['display_name' => 'required|string|max:60']));

        return $membership;
    }

    /** POST /members/{member}/promote: make a member of the caller's organization an owner. */
    public function promote(Request $request, Membership $member)
    {
        $this->authorize('manage', $member->organization);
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
