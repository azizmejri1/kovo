<?php

namespace App\Http\Controllers;

use App\Models\Ticket;
use Illuminate\Http\Request;

class TicketController extends Controller
{
    public function index(Request $request)
    {
        return Ticket::where('organization_id', $request->user()->membership->organization_id)->get();
    }

    public function show(Request $request, string $id)
    {
        return Ticket::findOrFail($id);
    }

    public function move(Request $request, string $id)
    {
        $ticket = Ticket::where('organization_id', $request->user()->membership->organization_id)->findOrFail($id);
        $ticket->inbox_id = $request->input('inbox_id');
        $ticket->save();

        return $ticket;
    }
}
