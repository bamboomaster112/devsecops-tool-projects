class OrdersController < ApplicationController
  STEPS = %w[ship cancel].freeze

  # GET /orders?status=paid
  def index
    @orders = current_user.orders.where(status: params[:status])
  end

  # GET /orders/:id
  def show
    @order = current_user.orders.find(params[:id])
  end

  # POST /orders
  def create
    @order = current_user.orders.create(order_params)
    redirect_to @order
  end

  # GET /orders/:id/export?file=orders.csv
  def export
    system("zip", "-q", "/tmp/export.zip", File.basename(params[:file].to_s))
    send_file "/tmp/export.zip"
  end

  # POST /orders/:id/run?step=ship
  def run
    @order = current_user.orders.find(params[:id])
    step = STEPS.find { |s| s == params[:step] } or return head(:bad_request)
    @order.public_send(step)
    redirect_to @order
  end

  private

  def order_params
    params.require(:order).permit(:item, :quantity, :note)
  end
end
