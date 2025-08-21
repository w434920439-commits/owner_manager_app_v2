from datetime import date, datetime, timedelta
from typing import Optional, List, Annotated
from fastapi import FastAPI, Depends, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, Column, Integer, String, Date, DateTime, Float, ForeignKey, func, select
from sqlalchemy.orm import declarative_base, sessionmaker, relationship, Session
from pathlib import Path

DATABASE_URL = "sqlite:///./app.db"
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

SECRET_KEY = "change_me_in_production_very_secret"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60*24*7

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
def get_password_hash(p): return pwd_context.hash(p)
def verify_password(p, h): 
    try: return pwd_context.verify(p,h)
    except: return False

class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    username: str

def create_access_token(data: dict):
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode = {**data, "exp": expire}
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String, unique=True, index=True, nullable=False)
    full_name = Column(String, nullable=True)
    role = Column(String, nullable=False, default="manager")
    password_hash = Column(String, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

class Task(Base):
    __tablename__ = "tasks"
    id = Column(Integer, primary_key=True)
    title = Column(String, nullable=False)
    description = Column(String, nullable=True)
    due_date = Column(Date, nullable=True)
    branch_id = Column(Integer, default=1)
    assigned_to = Column(Integer, ForeignKey("users.id"), nullable=False)
    status = Column(String, default="pending")
    created_at = Column(DateTime, default=datetime.utcnow)

class Sale(Base):
    __tablename__ = "sales"
    id = Column(Integer, primary_key=True)
    date = Column(Date, nullable=False)
    total_sales = Column(Float, default=0.0)
    cash_deposited = Column(Float, default=0.0)
    cash_undeposited = Column(Float, default=0.0)
    returns_amount = Column(Float, default=0.0)
    net_cash = Column(Float, default=0.0)
    notes = Column(String, nullable=True)
    manager_id = Column(Integer, ForeignKey("users.id"), nullable=False)

class UserCreate(BaseModel):
    username: str
    full_name: Optional[str] = None
    role: str = Field(pattern="^(owner|manager)$")
    password: str

class UserOut(BaseModel):
    id: int
    username: str
    full_name: Optional[str]
    role: str
    class Config: from_attributes = True

class TaskCreate(BaseModel):
    title: str
    description: Optional[str] = None
    due_date: Optional[date] = None
    assigned_to: int
    branch_id: int = 1

class TaskOut(BaseModel):
    id: int
    title: str
    description: Optional[str] = None
    due_date: Optional[date] = None
    assigned_to: int
    branch_id: int
    status: str
    class Config: from_attributes = True

class SaleCreate(BaseModel):
    date: date
    total_sales: float = 0.0
    cash_deposited: float = 0.0
    cash_undeposited: float = 0.0
    returns_amount: float = 0.0
    net_cash: Optional[float] = None
    notes: Optional[str] = None

class SaleOut(BaseModel):
    id: int
    date: date
    total_sales: float
    cash_deposited: float
    cash_undeposited: float
    returns_amount: float
    net_cash: float
    notes: Optional[str]
    class Config: from_attributes = True

app = FastAPI(title="Owner & Manager PRO v2")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

STATIC_DIR = str((Path(__file__).parent.parent / "static").resolve())
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
security = HTTPBearer()

def get_db():
    db = SessionLocal()
    try: yield db
    finally: db.close()

class CurrentUser(BaseModel):
    id: int; username: str; role: str

from jose import JWTError, jwt
def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security), db: Session = Depends(get_db)) -> CurrentUser:
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub"); role = payload.get("role")
    except JWTError:
        raise HTTPException(status_code=401, detail="Could not validate credentials")
    user = db.scalar(select(User).where(User.username==username))
    if not user: raise HTTPException(status_code=401, detail="User not found")
    return CurrentUser(id=user.id, username=user.username, role=user.role)

class LoginBody(BaseModel):
    username: str; password: str

@app.post("/auth/login", response_model=Token)
def login(body: LoginBody, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.username==body.username))
    if not user or not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = create_access_token({"sub": user.username, "role": user.role})
    return Token(access_token=token, role=user.role, username=user.username)

@app.get("/users/", response_model=List[UserOut])
def list_users(current: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    return db.scalars(select(User).order_by(User.id)).all()

@app.post("/users/", response_model=UserOut, status_code=201)
def create_user(user: UserCreate, current: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    if current.role != "owner": raise HTTPException(status_code=403, detail="Only owner can create users")
    if user.role not in ("owner","manager"): raise HTTPException(status_code=400, detail="role must be 'owner' or 'manager'")
    if db.scalar(select(User).where(User.username==user.username)): raise HTTPException(status_code=409, detail="username already exists")
    row = User(username=user.username, full_name=user.full_name, role=user.role, password_hash=get_password_hash(user.password))
    db.add(row); db.commit(); db.refresh(row); return row

@app.get("/tasks", response_model=List[TaskOut])
def list_tasks(scope: Optional[str]=None, current: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    q = select(Task)
    if scope=="today": q = q.where(Task.due_date==date.today())
    if current.role=="manager": q = q.where(Task.assigned_to==current.id)
    return db.scalars(q.order_by(Task.id.desc())).all()

@app.post("/tasks/", response_model=TaskOut, status_code=201)
def create_task(body: TaskCreate, current: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    if current.role!="owner": raise HTTPException(status_code=403, detail="Only owner can create tasks")
    assignee = db.get(User, body.assigned_to)
    if not assignee or assignee.role!="manager": raise HTTPException(status_code=400, detail="assigned_to must be a manager")
    row = Task(title=body.title, description=body.description, due_date=body.due_date, branch_id=body.branch_id, assigned_to=body.assigned_to)
    db.add(row); db.commit(); db.refresh(row); return row

@app.patch("/tasks/{task_id}/complete", response_model=TaskOut)
def complete_task(task_id: int, current: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    t = db.get(Task, task_id)
    if not t: raise HTTPException(status_code=404, detail="task not found")
    if current.role=="manager" and t.assigned_to!=current.id: raise HTTPException(status_code=403, detail="not your task")
    t.status="done"; db.commit(); db.refresh(t); return t

@app.get("/sales", response_model=List[SaleOut])
def list_sales(start: Optional[date]=None, end: Optional[date]=None, db: Session = Depends(get_db), current: CurrentUser = Depends(get_current_user)):
    q = select(Sale)
    if start: q = q.where(Sale.date>=start)
    if end: q = q.where(Sale.date<=end)
    if current.role=="manager": q = q.where(Sale.manager_id==current.id)
    return db.scalars(q.order_by(Sale.date.desc(), Sale.id.desc())).all()

@app.post("/sales/", response_model=SaleOut, status_code=201)
def create_sale(body: SaleCreate, db: Session = Depends(get_db), current: CurrentUser = Depends(get_current_user)):
    if current.role!="manager": raise HTTPException(status_code=403, detail="Only manager can create sales")
    net = body.net_cash if body.net_cash is not None else (body.cash_deposited or 0)+(body.cash_undeposited or 0)-(body.returns_amount or 0)
    row = Sale(date=body.date, total_sales=body.total_sales or 0.0, cash_deposited=body.cash_deposited or 0.0,
               cash_undeposited=body.cash_undeposited or 0.0, returns_amount=body.returns_amount or 0.0,
               net_cash=net, notes=body.notes, manager_id=current.id)
    db.add(row); db.commit(); db.refresh(row); return row

@app.get("/metrics/summary")
def metrics_summary(db: Session = Depends(get_db), current: CurrentUser = Depends(get_current_user)):
    today = date.today()
    start_week = today - timedelta(days=today.weekday())
    start_month = today.replace(day=1)
    start_30 = today - timedelta(days=30)
    start_year = today.replace(month=1, day=1)
    def sum_between(start,end):
        return float(db.scalar(select(func.sum(Sale.total_sales)).where(Sale.date>=start, Sale.date<=end)) or 0.0)
    return {"daily": sum_between(today,today),"weekly": sum_between(start_week,today),"monthly": sum_between(start_month,today),"last_30_days": sum_between(start_30,today),"yearly": sum_between(start_year,today)}

@app.on_event("startup")
def on_startup():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        if not db.scalar(select(User).where(User.username=="owner")):
            db.add(User(username="owner", full_name="System Owner", role="owner", password_hash=get_password_hash("owner123")))
        if not db.scalar(select(User).where(User.username=="manager")):
            db.add(User(username="manager", full_name="Branch Manager", role="manager", password_hash=get_password_hash("manager123")))
        db.commit()
    finally:
        db.close()
