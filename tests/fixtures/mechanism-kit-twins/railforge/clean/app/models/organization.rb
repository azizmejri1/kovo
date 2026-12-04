class Organization < ApplicationRecord
  has_many :memberships
  has_many :projects
  has_many :teams
  has_many :tasks
end
