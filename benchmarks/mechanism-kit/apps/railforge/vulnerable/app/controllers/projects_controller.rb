# frozen_string_literal: true

class ProjectsController < ApplicationController
  def index
    render json: current_org.projects.to_a
  end

  def show
    project = Project.find(params[:id])
    render json: project
  end
end
