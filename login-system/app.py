from flask import Flask, render_template, request, redirect, url_for, flash
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from sqlalchemy import or_

app = Flask(__name__)
app.config['SECRET_KEY'] = 'clave-secreta'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///usuarios.db'

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'info'

# ===============================
# MODELOS
# ===============================
class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(60), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=db.func.current_timestamp())
    transactions = db.relationship('Transaction', backref='user', cascade="all, delete-orphan")

    def __repr__(self):
        return f"User('{self.username or self.email}')"

class Transaction(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    amount = db.Column(db.Float, nullable=False)
    type = db.Column(db.String(50), nullable=False)
    fraud_alert = db.Column(db.Boolean, default=False)
    date = db.Column(db.DateTime, default=db.func.current_timestamp())

# ===============================
# LOGIN MANAGER
# ===============================
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# ===============================
# RUTAS
# ===============================

# LOGIN
@app.route("/", methods=['GET', 'POST'])
@app.route("/login", methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('admin' if current_user.is_admin else 'dashboard'))

    if request.method == 'POST':
        email_or_username = request.form.get('email_or_username')
        password = request.form.get('password')

        if not email_or_username or not password:
            flash('Ingresa correo/usuario y contraseña.', 'danger')
            return redirect(url_for('login'))

        user = User.query.filter(or_(User.email==email_or_username, User.username==email_or_username)).first()
        if user and bcrypt.check_password_hash(user.password, password):
            login_user(user)
            return redirect(url_for('admin' if user.is_admin else 'dashboard'))
        else:
            flash('Inicio de sesión incorrecto. Revisa tus datos.', 'danger')

    return render_template('login.html')

# REGISTRO
@app.route("/register", methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('admin' if current_user.is_admin else 'dashboard'))

    if request.method == 'POST':
        email = request.form.get('email')
        username = request.form.get('username')
        password = request.form.get('password')

        if not email or not password:
            flash('Correo y contraseña son obligatorios.', 'danger')
            return redirect(url_for('register'))

        if User.query.filter_by(email=email).first():
            flash('El correo ya está registrado.', 'danger')
            return redirect(url_for('register'))

        if username and User.query.filter_by(username=username).first():
            flash('El nombre de usuario ya existe.', 'danger')
            return redirect(url_for('register'))

        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')
        user = User(email=email, username=username, password=hashed_password)
        db.session.add(user)
        db.session.commit()
        flash('¡Cuenta creada! Ahora puedes iniciar sesión.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')

# DASHBOARD USUARIO
@app.route("/dashboard")
@login_required
def dashboard():
    if current_user.is_admin:
        # Redirige al admin al panel de administración
        return redirect(url_for('admin'))

    transactions = Transaction.query.filter_by(user_id=current_user.id).order_by(Transaction.date.desc()).all()
    return render_template('dashboard.html', current_user=current_user, transactions=transactions)

# PANEL ADMIN
@app.route("/admin")
@login_required
def admin():
    if not current_user.is_admin:
        flash('No tienes permisos para ver esta página.', 'danger')
        return redirect(url_for('dashboard'))

    usuarios = User.query.all()
    transactions = Transaction.query.order_by(Transaction.date.desc()).all()
    return render_template('admin.html', usuarios=usuarios, transactions=transactions)

# ===============================
# CRUD USUARIOS
# ===============================
# EDITAR USUARIO (admin)
@app.route("/admin/edit_user/<int:user_id>", methods=['GET', 'POST'])
@login_required
def edit_user(user_id):
    if not current_user.is_admin:
        flash('No tienes permisos.', 'danger')
        return redirect(url_for('dashboard'))

    user = User.query.get_or_404(user_id)

    if request.method == 'POST':
        new_username = request.form.get('username')
        new_email = request.form.get('email')
        is_admin = True if request.form.get('is_admin') == 'on' else False

        if new_username != user.username and User.query.filter_by(username=new_username).first():
            flash('El nombre de usuario ya existe.', 'danger')
            return redirect(url_for('edit_user', user_id=user.id))

        if new_email != user.email and User.query.filter_by(email=new_email).first():
            flash('El correo ya está registrado.', 'danger')
            return redirect(url_for('edit_user', user_id=user.id))

        user.username = new_username
        user.email = new_email
        user.is_admin = is_admin
        db.session.commit()
        flash('Usuario actualizado.', 'success')
        return redirect(url_for('admin'))

    return render_template('edit_user.html', user=user)

# EDITAR PROPIO PERFIL (usuarios normales)
@app.route("/edit_profile", methods=['GET', 'POST'])
@login_required
def edit_profile():
    user = current_user

    if request.method == 'POST':
        new_username = request.form.get('username')
        new_email = request.form.get('email')

        if new_username != user.username and User.query.filter_by(username=new_username).first():
            flash('El nombre de usuario ya existe.', 'danger')
            return redirect(url_for('edit_profile'))

        if new_email != user.email and User.query.filter_by(email=new_email).first():
            flash('El correo ya está registrado.', 'danger')
            return redirect(url_for('edit_profile'))

        user.username = new_username
        user.email = new_email
        db.session.commit()
        flash('Perfil actualizado.', 'success')
        return redirect(url_for('dashboard'))

    return render_template('edit_user_self.html', user=user)

@app.route("/admin/delete_user/<int:user_id>", methods=['POST'])
@login_required
def delete_user(user_id):
    if not current_user.is_admin:
        flash('No tienes permisos.', 'danger')
        return redirect(url_for('dashboard'))

    user = User.query.get_or_404(user_id)
    db.session.delete(user)
    db.session.commit()
    flash('Usuario eliminado.', 'success')
    return redirect(url_for('admin'))

# ===============================
# CRUD TRANSACCIONES
# ===============================
from fraud_detector import FraudDetector

# Crear una instancia global del detector de fraude
fraud_detector = FraudDetector()

@app.route("/add_transaction", methods=['POST'])
@login_required
def add_transaction():
    amount = request.form.get('amount')
    tx_type = request.form.get('type')

    if not amount or not tx_type:
        flash('Todos los campos son obligatorios.', 'danger')
        return redirect(url_for('dashboard'))

    amount = float(amount)
    # Usar el modelo de detección de fraude
    fraud_alert = fraud_detector.predict_fraud(amount)
    
    tx = Transaction(user_id=current_user.id, amount=amount, type=tx_type, fraud_alert=fraud_alert)
    db.session.add(tx)
    db.session.commit()
    
    if fraud_alert:
        flash('¡Alerta! Esta transacción ha sido marcada como posiblemente fraudulenta.', 'warning')
    else:
        flash('Transacción registrada correctamente.', 'success')
    return redirect(url_for('dashboard'))

@app.route("/edit_transaction/<int:tx_id>", methods=['GET', 'POST'])
@login_required
def edit_transaction(tx_id):
    tx = Transaction.query.get_or_404(tx_id)
    if not current_user.is_admin and tx.user_id != current_user.id:
        flash('No tienes permisos.', 'danger')
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        amount = float(request.form.get('amount'))
        tx.amount = amount
        tx.type = request.form.get('type')
        # Usar el modelo de detección de fraude
        tx.fraud_alert = fraud_detector.predict_fraud(amount)
        db.session.commit()
        
        if tx.fraud_alert:
            flash('¡Alerta! Esta transacción ha sido marcada como posiblemente fraudulenta.', 'warning')
        else:
            flash('Transacción actualizada.', 'success')
        return redirect(url_for('admin') if current_user.is_admin else 'dashboard')

    return render_template('edit_transaction.html', tx=tx)

@app.route("/delete_transaction/<int:tx_id>", methods=['POST'])
@login_required
def delete_transaction(tx_id):
    tx = Transaction.query.get_or_404(tx_id)
    if not current_user.is_admin and tx.user_id != current_user.id:
        flash('No tienes permisos.', 'danger')
        return redirect(url_for('dashboard'))

    db.session.delete(tx)
    db.session.commit()
    flash('Transacción eliminada.', 'success')
    return redirect(url_for('admin') if current_user.is_admin else 'dashboard')

# ===============================
# REPORTES Y SIMULACIONES
# ===============================
@app.route("/reports")
@login_required
def reports():
    # Obtener parámetros de filtro
    start_date = request.args.get('start_date')
    end_date = request.args.get('end_date')
    transaction_type = request.args.get('transaction_type')
    fraud_status = request.args.get('fraud_status')

    # Construir query base
    query = Transaction.query

    # Aplicar filtros
    if start_date:
        query = query.filter(Transaction.date >= start_date)
    if end_date:
        query = query.filter(Transaction.date <= end_date)
    if transaction_type:
        query = query.filter(Transaction.type == transaction_type)
    if fraud_status is not None:
        query = query.filter(Transaction.fraud_alert == bool(int(fraud_status)))

    # Si no es admin, solo mostrar transacciones propias
    if not current_user.is_admin:
        query = query.filter(Transaction.user_id == current_user.id)

    transactions = query.order_by(Transaction.date.desc()).all()

    # Calcular estadísticas
    stats = {
        'total_transactions': len(transactions),
        'total_amount': sum(tx.amount for tx in transactions),
        'fraud_alerts': sum(1 for tx in transactions if tx.fraud_alert),
        'avg_amount': sum(tx.amount for tx in transactions) / len(transactions) if transactions else 0
    }

    return render_template('reports.html', transactions=transactions, stats=stats)

@app.route("/simulate", methods=['GET', 'POST'])
@login_required
def simulate():
    if request.method == 'POST':
        amount = float(request.form.get('amount'))
        
        # Usar el detector de fraude para simular
        is_fraud = fraud_detector.predict_fraud(amount)
        
        # Guardar la simulación como una transacción especial
        tx = Transaction(
            user_id=current_user.id,
            amount=amount,
            type='simulacion',
            fraud_alert=is_fraud
        )
        db.session.add(tx)
        db.session.commit()
        
        flash(f'Simulación completada. Resultado: {"Posible fraude" if is_fraud else "Transacción normal"}', 
              'warning' if is_fraud else 'success')
        return redirect(url_for('reports'))
        
    return render_template('simulate.html')

# LOGOUT
@app.route("/logout")
def logout():
    logout_user()
    return redirect(url_for('login'))

# ===============================
# MAIN
# ===============================
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        # Crear admin por defecto si no existe
        if not User.query.filter_by(email="admin@correo.com").first():
            hashed_password = bcrypt.generate_password_hash("123456").decode('utf-8')
            admin = User(email="admin@correo.com", username="admin", password=hashed_password, is_admin=True)
            db.session.add(admin)
            db.session.commit()
            print("Admin creado: admin@correo.com / 123456")
    app.run(debug=True)
