import numpy as np
from tensorflow import keras
from sklearn.preprocessing import StandardScaler
import joblib
import os

class FraudDetector:
    def __init__(self):
        # Cargar el modelo
        model_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'model_standard_scaler.h5')
        self.model = keras.models.load_model(model_path, compile=False)
        self.threshold = 0.7  # umbral definido en el notebook
        
        # Crear un nuevo scaler ya que necesitamos procesar una transacción a la vez
        self.scaler = StandardScaler()
        
    def preprocess_transaction(self, amount):
        # Crear un vector con 29 características (como en el dataset original)
        # Por simplicidad, solo usaremos el monto y rellenaremos el resto con ceros
        features = np.zeros(29)
        features[28] = amount  # El monto era la última característica en el dataset original
        
        # Reshape para que tenga la forma correcta para el modelo
        features = features.reshape(1, -1)
        
        # Escalar los datos
        scaled_features = self.scaler.fit_transform(features)
        return scaled_features
        
    def predict_fraud(self, amount):
        # Preprocesar la transacción
        processed_tx = self.preprocess_transaction(amount)
        
        # Hacer la predicción con el autoencoder
        prediction = self.model.predict(processed_tx)
        
        # Calcular el MSE
        mse = ((processed_tx - prediction)**2).mean(axis=1)
        
        # Determinar si es fraude basado en el umbral
        is_fraud = mse > self.threshold
        
        return bool(is_fraud[0])