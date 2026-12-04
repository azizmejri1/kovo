# frozen_string_literal: true

ActiveRecord::Schema.define(version: 2026_11_01_000000) do
  create_table "organizations", id: :uuid do |t|
    t.string "name", null: false
  end

  create_table "users", id: :uuid do |t|
    t.string "email", null: false
    t.string "api_token", null: false
  end

  create_table "memberships", id: :uuid do |t|
    t.uuid "organization_id", null: false
    t.uuid "user_id", null: false
    t.string "role", null: false
    t.string "display_name"
  end

  create_table "projects", id: :uuid do |t|
    t.uuid "organization_id", null: false
    t.string "name", null: false
  end

  create_table "teams", id: :uuid do |t|
    t.uuid "organization_id", null: false
    t.string "name", null: false
  end

  create_table "tasks", id: :uuid do |t|
    t.uuid "organization_id", null: false
    t.uuid "team_id", null: false
    t.string "title", null: false
  end
end
