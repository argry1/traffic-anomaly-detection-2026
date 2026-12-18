from django.urls import path

from . import views

urlpatterns = [
    path('', views.upload_traffic_file, name='upload_traffic_file'),
]