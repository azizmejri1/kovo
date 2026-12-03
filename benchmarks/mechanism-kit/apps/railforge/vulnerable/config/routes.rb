# frozen_string_literal: true

Rails.application.routes.draw do
  get "/projects", to: "projects#index"
  get "/projects/:id", to: "projects#show"
  patch "/membership", to: "memberships#update"
  patch "/memberships/:id/role", to: "memberships#update_role"
  delete "/memberships/:id", to: "memberships#destroy"
  get "/tasks", to: "tasks#index"
  post "/tasks", to: "tasks#create"
end
