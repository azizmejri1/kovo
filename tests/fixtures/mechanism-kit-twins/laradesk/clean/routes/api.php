<?php

use App\Http\Controllers\MemberController;
use App\Http\Controllers\TicketController;
use Illuminate\Support\Facades\Route;

Route::middleware('auth:sanctum')->group(function () {
    Route::get('/tickets', [TicketController::class, 'index']);
    Route::get('/tickets/{id}', [TicketController::class, 'show']);
    Route::patch('/tickets/{id}/inbox', [TicketController::class, 'move']);
    Route::patch('/me/membership', [MemberController::class, 'updateProfile']);
    Route::post('/members/{member}/promote', [MemberController::class, 'promote']);
    Route::delete('/members/{member}', [MemberController::class, 'remove']);
});
