Rails.application.routes.draw do
  resources :orders, only: [:index, :show, :create] do
    member do
      get :export
      post :run
    end
  end
end
