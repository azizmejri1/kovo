<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Model;

class Inbox extends Model
{
    use HasUuids;

    protected $fillable = ['name'];
}
