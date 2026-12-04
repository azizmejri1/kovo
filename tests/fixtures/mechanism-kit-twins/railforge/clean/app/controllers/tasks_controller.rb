# frozen_string_literal: true

class TasksController < ApplicationController
  def index
    render json: current_org.tasks.to_a
  end

  def create
    team = current_org.teams.find(params.require(:task)[:team_id])
    task = current_org.tasks.create!(title: task_params[:title], team_id: team.id)
    render json: task, status: :created
  end

  private

  def task_params
    params.require(:task).permit(:title)
  end
end
