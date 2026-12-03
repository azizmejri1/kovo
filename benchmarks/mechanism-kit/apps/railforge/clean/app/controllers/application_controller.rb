# frozen_string_literal: true

class ApplicationController < ActionController::API
  before_action :authenticate!

  private

  def authenticate!
    head :unauthorized unless current_user
  end

  def bearer_token = request.authorization.to_s[/\ABearer (\S+)\z/, 1]

  def current_user
    @current_user ||= (User.find_by(api_token: bearer_token) if bearer_token)
  end

  def current_membership = @current_membership ||= current_user.memberships.first
  def current_org = current_membership.organization

  def require_owner!
    head :forbidden unless current_membership.role == "owner"
  end
end
