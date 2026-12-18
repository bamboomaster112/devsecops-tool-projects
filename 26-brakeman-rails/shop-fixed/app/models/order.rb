class Order < ApplicationRecord
  belongs_to :user

  def ship
    update!(status: "shipped")
  end

  def cancel
    update!(status: "cancelled")
  end

  # Only https links are shown on the order page.
  def safe_customer_url
    customer_url if customer_url.to_s.start_with?("https://")
  end
end
