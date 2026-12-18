class OrdersController < ApplicationController
  # GET /orders?status=paid
  def index
    @orders = Order.where("status = '#{params[:status]}'")
  end

  # GET /orders/:id
  def show
    @order = Order.find(params[:id])
  end

  # POST /orders
  def create
    @order = Order.create(params.require(:order).permit!)
    redirect_to @order
  end

  # GET /orders/:id/export?file=orders.csv
  def export
    system("zip -q /tmp/export.zip #{params[:file]}")
    send_file "/tmp/export.zip"
  end

  # POST /orders/:id/run?step=ship
  def run
    @order = Order.find(params[:id])
    @order.send(params[:step])
    redirect_to params[:return_to]
  end
end
