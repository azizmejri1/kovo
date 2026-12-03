# frozen_string_literal: true

class MembershipsController < ApplicationController
  before_action :require_owner!, only: [:update_role, :destroy]

  # PATCH /membership: the caller edits their own profile.
  def update
    current_membership.update!(membership_params)
    render json: current_membership
  end

  # PATCH /memberships/:id/role: promote / demote a member of the caller's organization.
  def update_role
    membership = current_org.memberships.find(params[:id])
    role = params.require(:role)
    return head :unprocessable_entity unless %w[owner member].include?(role)

    membership.update!(role: role)
    render json: membership
  end

  def destroy
    current_org.memberships.find(params[:id]).destroy!
    head :no_content
  end

  private

  def membership_params
    params.require(:membership).permit(:display_name)
  end
end
