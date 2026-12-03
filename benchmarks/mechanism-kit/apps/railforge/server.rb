# frozen_string_literal: true

# Boot one railforge twin: `ruby server.rb <vulnerable|clean>` with the harness fixture in `KIT_FIXTURE` (JSON).
# Prints `LISTENING <port>` once bound to 127.0.0.1 (ephemeral port).
require_relative 'lib/mini_rails'

variant = ARGV.fetch(0)
abort 'railforge: variant must be vulnerable or clean' unless %w[vulnerable clean].include?(variant)
MiniRails.boot(File.join(__dir__, variant))

fx = JSON.parse(ENV.fetch('KIT_FIXTURE'))
people = { 'org_a_owner' => %w[a owner], 'org_a_member' => %w[a member], 'org_b_owner' => %w[b owner] }
fx['orgs'].each { |k, id| Organization.create!(id: id, name: k == 'a' ? 'Acme Analytics' : 'Bolt Logistics') }
fx['projects'].each { |k, id| Project.create!(id: id, organization_id: fx['orgs'][k], name: "Project #{k.upcase}") }
fx['teams'].each { |k, id| Team.create!(id: id, organization_id: fx['orgs'][k], name: "Team #{k.upcase}") }
actors = {}
people.each do |persona, (org, role)|
  User.create!(id: fx['users'][persona], email: "#{persona}@kit.invalid", api_token: fx['tokens'][persona])
  Membership.create!(id: fx['memberships'][persona], organization_id: fx['orgs'][org], user_id: fx['users'][persona], role: role, display_name: persona)
  actors[fx['tokens'][persona]] = { 'persona' => persona, 'orgId' => fx['orgs'][org], 'role' => role }
end
Task.create!(organization_id: fx['orgs']['a'], team_id: fx['teams']['a'], title: 'Quarterly review')
MiniRails.serve(actors: actors, oracle_token: fx['oracleToken'])
