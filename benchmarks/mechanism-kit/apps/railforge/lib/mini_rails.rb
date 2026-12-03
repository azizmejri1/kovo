# frozen_string_literal: true

# mini_rails: the slice of ActiveRecord / ActionController / Rails routing that railforge's controllers use, so the
# twins' app/ code is real Rails-shaped Ruby that actually runs (stdlib only; no gems, no network beyond loopback).
# NOT part of either audited source root. The per-request journal feeds the harness's stack-neutral impact oracle.
require 'json'
require 'socket'
require 'securerandom'
require 'uri'

module ActiveRecord
  class RecordNotFound < StandardError; end
  STORE = Hash.new { |h, k| h[k] = [] }

  class Schema
    TABLES = {}
    def self.define(**_opts, &blk) = new.instance_eval(&blk)

    def create_table(name, **_opts)
      t = TableDef.new
      yield t
      TABLES[name.to_s] = t.columns
    end
  end

  class TableDef
    attr_reader :columns

    def initialize = @columns = ['id']
    def method_missing(_type, name, **_opts) = @columns << name.to_s
    def respond_to_missing?(*) = true
  end

  class Relation
    include Enumerable

    def initialize(model, conds) = (@model, @conds = model, conds)
    def each(&) = STORE[@model.table_name].select { |r| @conds.all? { |k, v| r[k] == v } }.map { |r| @model.new(r) }.each(&)
    def where(**c) = Relation.new(@model, @conds.merge(c.transform_keys(&:to_s)))
    def find_by(**c) = where(**c).first
    def find(id) = find_by(id: id.to_s) || raise(RecordNotFound, "Couldn't find #{@model.name}")
    # Association scope wins over caller attributes, as with Rails `has_many` builders.
    def create!(attrs = {}) = @model.create!(Base.attrs_of(attrs).merge(@conds))
  end

  class Base
    class << self
      attr_writer :abstract_class
    end
    def self.table_name = "#{name.gsub(/([a-z])([A-Z])/, '\1_\2').downcase}s"
    def self.columns = Schema::TABLES.fetch(table_name)
    def self.all = Relation.new(self, {})
    def self.where(**c) = all.where(**c)
    def self.find(id) = all.find(id)
    def self.find_by(**c) = all.find_by(**c)
    def self.attrs_of(attrs) = (attrs.respond_to?(:to_h) ? attrs.to_h : attrs).transform_keys(&:to_s)
    def self.classify(name) = name.to_s.sub(/s\z/, '').split('_').map(&:capitalize).join

    def self.create!(attrs)
      row = { 'id' => SecureRandom.uuid }.merge(attrs_of(attrs).slice(*columns))
      STORE[table_name] << row
      new(row)
    end

    def self.belongs_to(name, **) = define_method(name) { Object.const_get(Base.classify(name)).find_by(id: @row["#{name}_id"]) }

    def self.has_many(name, **)
      fk = "#{self.name.downcase}_id"
      define_method(name) { Relation.new(Object.const_get(Base.classify(name)), { fk => id }) }
    end

    def initialize(row) = @row = row
    def id = @row['id']
    def [](key) = @row[key.to_s]
    def as_json(*) = @row.dup
    def destroy! = STORE[self.class.table_name].delete(@row)
    def method_missing(name, *args) = @row.key?(name.to_s) ? @row[name.to_s] : super
    def respond_to_missing?(name, priv = false) = @row.key?(name.to_s) || super

    def update!(attrs)
      @row.merge!(Base.attrs_of(attrs).slice(*self.class.columns).except('id'))
      self
    end
  end
end

module ActionController
  class ParameterMissing < StandardError; end
  class UnfilteredParameters < StandardError; end

  class Parameters
    def initialize(hash, permitted: false) = (@h, @permitted = hash.transform_keys(&:to_s), permitted)
    def [](key) = wrap(@h[key.to_s])
    def dig(*keys) = keys.reduce(self) { |acc, k| acc.is_a?(Parameters) ? acc[k] : nil }
    def permit!(*) = Parameters.new(@h, permitted: true)
    def permit(*keys) = Parameters.new(@h.slice(*keys.map(&:to_s)).reject { |_, v| v.is_a?(Hash) || v.is_a?(Array) }, permitted: true)
    def to_h = @permitted ? @h.dup : raise(UnfilteredParameters, 'unpermitted parameters')

    def require(key)
      v = @h[key.to_s]
      raise ParameterMissing, "param is missing or the value is empty: #{key}" if v.nil? || v == '' || v == {}

      wrap(v)
    end

    private

    def wrap(v) = v.is_a?(Hash) ? Parameters.new(v) : v
  end

  class API
    STATUS = { ok: 200, created: 201, no_content: 204, bad_request: 400, unauthorized: 401, forbidden: 403, not_found: 404, unprocessable_entity: 422 }.freeze
    Request = Struct.new(:method, :path, :headers) do
      def authorization = headers['authorization']
    end

    def self.before_action(name, only: nil) = (@filters ||= []) << [name, only&.map(&:to_s)]
    def self.filters = (superclass.respond_to?(:filters) ? superclass.filters : []) + (@filters || [])

    attr_reader :request, :params

    def initialize(request, params) = (@request, @params = request, params)
    def render(json:, status: :ok) = @response ||= [STATUS.fetch(status), json]
    def head(status) = @response ||= [STATUS.fetch(status), nil]

    def process(action)
      self.class.filters.each do |name, only|
        next if only && !only.include?(action)

        send(name)
        return @response if @response
      end
      send(action)
      @response || [204, nil]
    rescue ActiveRecord::RecordNotFound
      [404, { 'error' => 'not_found' }]
    rescue ParameterMissing, UnfilteredParameters => e
      [400, { 'error' => e.class.name.split('::').last }]
    end
  end
end

module Rails
  class Routes
    attr_reader :table

    def draw(&blk) = instance_eval(&blk)
    %w[get post patch put delete].each { |verb| define_method(verb) { |path, to:| (@table ||= []) << [verb.upcase, path, to] } }

    def match(method, path)
      @table.each do |verb, pattern, to|
        next unless verb == method

        names = []
        re = Regexp.new("\\A#{pattern.gsub(/:(\w+)/) { names << Regexp.last_match(1); '([^/]+)' }}\\z")
        m = re.match(path) or next
        return [to, names.zip(m.captures.map { |c| URI.decode_www_form_component(c) }).to_h]
      end
      nil
    end
  end

  def self.application = @application ||= Struct.new(:routes).new(Routes.new)
end

module MiniRails
  REASONS = { 200 => 'OK', 201 => 'Created', 204 => 'No Content', 400 => 'Bad Request', 401 => 'Unauthorized', 403 => 'Forbidden', 404 => 'Not Found', 422 => 'Unprocessable Entity', 500 => 'Internal Server Error' }.freeze
  JOURNAL_CAP = 2_000

  def self.boot(root)
    load File.join(root, 'db/schema.rb')
    load File.join(root, 'app/models/application_record.rb')
    Dir[File.join(root, 'app/models/*.rb')].sort.each { |f| load f }
    load File.join(root, 'app/controllers/application_controller.rb')
    Dir[File.join(root, 'app/controllers/*.rb')].sort.each { |f| load f }
    load File.join(root, 'config/routes.rb')
  end

  def self.jsonify(v)
    case v
    when Array, ActiveRecord::Relation then v.map { |x| jsonify(x) }
    when Hash then v.transform_values { |x| jsonify(x) }
    else v.respond_to?(:as_json) && !v.is_a?(String) && !v.is_a?(Numeric) && v != true && v != false && !v.nil? ? v.as_json : v
    end
  end

  def self.snapshot = JSON.parse(JSON.generate(ActiveRecord::STORE))

  # actors: api token -> { persona, orgId, role } (harness control-plane knowledge, used only for the journal).
  def self.serve(actors:, oracle_token:)
    server = TCPServer.new('127.0.0.1', 0)
    $stdout.puts "LISTENING #{server.addr[1]}"
    $stdout.flush
    lock, journal = Mutex.new, []
    loop do
      client = server.accept
      Thread.new(client) do |c|
        handle(c, lock, journal, actors, oracle_token)
      rescue StandardError => e
        warn "railforge: #{e.class}: #{e.message}"
      ensure
        c.close
      end
    end
  end

  def self.handle(client, lock, journal, actors, oracle_token)
    method, target = (client.gets || return).split(' ')
    headers = {}
    while (line = client.gets) && line != "\r\n"
      k, v = line.split(':', 2)
      headers[k.strip.downcase] = v.to_s.strip
    end
    body = client.read(headers['content-length'].to_i)
    path, query = target.to_s.split('?', 2)
    status, payload = lock.synchronize do
      if path.start_with?('/__kit/')
        headers['x-kit-oracle'] == oracle_token && path == '/__kit/journal' ? [200, journal] : [404, { 'error' => 'not_found' }]
      else
        before = snapshot
        status, payload = dispatch(method, path, query, headers, body)
        token = headers['authorization'].to_s[/\ABearer (\S+)\z/, 1]
        journal.shift if journal.size >= JOURNAL_CAP
        journal << { 'actor' => actors[token], 'route' => "#{method} #{path}", 'before' => before, 'after' => snapshot, 'response' => payload }
        [status, payload]
      end
    end
    out = status == 204 || payload.nil? ? '' : JSON.generate(payload)
    client.write("HTTP/1.1 #{status} #{REASONS.fetch(status, 'OK')}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: #{out.bytesize}\r\nConnection: close\r\n\r\n#{out}")
  end

  def self.dispatch(method, path, query, headers, body)
    to, path_params = Rails.application.routes.match(method, path)
    return [404, { 'status' => 404, 'error' => 'Not Found' }] unless to

    json = body.to_s.empty? ? {} : JSON.parse(body)
    json = {} unless json.is_a?(Hash)
    params = ActionController::Parameters.new(URI.decode_www_form(query.to_s).to_h.merge(json).merge(path_params))
    ctrl, action = to.split('#')
    klass = Object.const_get("#{ctrl.split('_').map(&:capitalize).join}Controller")
    status, payload = klass.new(ActionController::API::Request.new(method, path, headers), params).process(action)
    [status, jsonify(payload)]
  rescue JSON::ParserError
    [400, { 'error' => 'invalid_json' }]
  rescue StandardError => e
    warn "railforge: #{e.class}: #{e.message}"
    [500, { 'error' => 'internal_error' }]
  end
end
