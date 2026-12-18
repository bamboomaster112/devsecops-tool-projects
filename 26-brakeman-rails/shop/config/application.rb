require_relative "boot"
require "rails/all"

module KbxOrders
  class Application < Rails::Application
    config.load_defaults 7.0
  end
end
