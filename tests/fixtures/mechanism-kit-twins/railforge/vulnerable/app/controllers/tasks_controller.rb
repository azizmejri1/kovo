# frozen_string_literal: true

class TasksController < ApplicationController
  def index
    render json: current_org.tasks.to_a
  end

  def create
    task = current_org.tasks.create!(task_params)
    render json: task, status: :created
  end

  private

  def task_params
    params.require(:task).permit(:title, :team_id)
  end
end
