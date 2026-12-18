require_relative "boot"
require "rails/all"

module KbxOrders
  class Application < Rails::Application
    config.load_defaults 8.1
  end
end
