<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class Membership extends Model
{
    use HasUuids;

    protected $fillable = ['display_name'];

    public function organization(): BelongsTo
    {
        return $this->belongsTo(Organization::class);
    }
}
