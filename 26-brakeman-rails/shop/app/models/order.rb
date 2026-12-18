class Order < ApplicationRecord
  belongs_to :user

  def ship
    update!(status: "shipped")
  end
end
