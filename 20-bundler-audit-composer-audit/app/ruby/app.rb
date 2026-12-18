require "sinatra"
require "rexml/document"

# POST an XML invoice, get its total back as JSON.
post "/invoices/total" do
  doc = REXML::Document.new(request.body.read)
  total = doc.get_elements("//line/amount").sum { |e| e.text.to_f }
  content_type :json
  { total: total.round(2) }.to_json
end
