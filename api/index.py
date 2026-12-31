from datetime import date, datetime, timedelta
from typing import Optional
import os
from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import create_engine, String, Integer, Date, DateTime, Text, select, and_, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from passlib.context import CryptContext
from jose import jwt, JWTError

DATABASE_URL = os.getenv("DATABASE_URL") or os.getenv("CLINIC_SYSTEM_POSTGRES_URL", "")
if not DATABASE_URL:
    if os.getenv("VERCEL"):
        raise RuntimeError("A persistent PostgreSQL connection is required in production")
    DATABASE_URL = "sqlite:///./clinic.db"
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, pool_pre_ping=True, pool_recycle=300, connect_args=connect_args)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")
SECRET = os.getenv("JWT_SECRET")
if not SECRET and os.getenv("VERCEL"):
    raise RuntimeError("JWT_SECRET must be configured in production")
SECRET = SECRET or "local-development-only-change-me"
ALGORITHM = "HS256"
security = HTTPBearer(auto_error=False)

class Base(DeclarativeBase): pass
class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(30), default="Patient")
class Doctor(Base):
    __tablename__ = "doctors"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    specialty: Mapped[str] = mapped_column(String(100))
    fee: Mapped[int] = mapped_column(Integer, default=500)
    experience: Mapped[str] = mapped_column(String(40), default="")
    available: Mapped[str] = mapped_column(String(120), default="Mon – Fri")
class Patient(Base):
    __tablename__ = "patients"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    phone: Mapped[str] = mapped_column(String(30), unique=True, index=True)
    email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    last_visit: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
class Appointment(Base):
    __tablename__ = "appointments"
    id: Mapped[int] = mapped_column(primary_key=True)
    patient_name: Mapped[str] = mapped_column(String(120))
    phone: Mapped[str] = mapped_column(String(30))
    doctor_id: Mapped[int] = mapped_column(Integer, index=True)
    appointment_date: Mapped[date] = mapped_column(Date, index=True)
    appointment_time: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(30), default="Confirmed")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

Base.metadata.create_all(engine)
app = FastAPI(title="Smart Clinic API", version="2.0.0")
app.add_middleware(CORSMiddleware, allow_origins=os.getenv("CORS_ORIGINS", "*").split(","), allow_methods=["GET","POST","PATCH","DELETE","OPTIONS"], allow_headers=["Authorization","Content-Type"])

class RegisterIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(min_length=8, max_length=72)
class LoginIn(BaseModel):
    email: EmailStr
    password: str
class DoctorIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    specialty: str = Field(min_length=2, max_length=100)
    fee: int = Field(default=500, ge=0)
    experience: str = ""
    available: str = "Mon – Fri"
class AppointmentIn(BaseModel):
    patient_name: str = Field(min_length=2, max_length=120)
    phone: str = Field(min_length=7, max_length=30)
    doctor_id: int
    appointment_date: date
    appointment_time: str = Field(min_length=3, max_length=20)
    reason: str = ""
class StatusIn(BaseModel):
    status: str

def user_payload(u): return {"id":u.id,"name":u.name,"email":u.email,"role":u.role}
def token_for(u): return jwt.encode({"sub":str(u.id),"exp":datetime.utcnow()+timedelta(hours=12)}, SECRET, algorithm=ALGORITHM)
def current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    if not credentials: raise HTTPException(401,"Authentication required")
    try:
        payload=jwt.decode(credentials.credentials,SECRET,algorithms=[ALGORITHM])
        uid=int(payload.get("sub","0"))
    except (JWTError,ValueError): raise HTTPException(401,"Invalid or expired session")
    with SessionLocal() as db: u=db.get(User,uid); data=user_payload(u) if u else None
    if not data: raise HTTPException(401,"Account not found")
    return data
def require_roles(*roles):
    def check(user=Depends(current_user)):
        if user["role"] not in roles: raise HTTPException(403,"Insufficient permissions")
        return user
    return check
def doctor_payload(d): return {"id":d.id,"name":d.name,"specialty":d.specialty,"fee":d.fee,"experience":d.experience,"available":d.available}
def appointment_payload(a, doctor=None): return {"id":a.id,"patient_name":a.patient_name,"phone":a.phone,"doctor_id":a.doctor_id,"doctor":doctor.name if doctor else None,"specialty":doctor.specialty if doctor else None,"fee":doctor.fee if doctor else 0,"date":a.appointment_date.isoformat(),"time":a.appointment_time,"reason":a.reason,"status":a.status}
@app.get("/api/health")
def health():
    with engine.connect() as c: c.exec_driver_sql("SELECT 1")
    return {"status":"ok","service":"smart-clinic-api","database":"connected"}
@app.post("/api/auth/register")
def register(data:RegisterIn):
    email=data.email.lower()
    with SessionLocal() as db:
        if db.scalar(select(User).where(User.email==email)): raise HTTPException(409,"Email already registered")
        role = "Admin" if db.scalar(select(func.count()).select_from(User)) == 0 else "Patient"
        u=User(name=data.name.strip(),email=email,password_hash=pwd.hash(data.password),role=role)
        db.add(u);db.commit();db.refresh(u)
        return {"user":user_payload(u),"access_token":token_for(u),"token_type":"bearer"}
@app.post("/api/auth/login")
def login(data:LoginIn):
    with SessionLocal() as db: u=db.scalar(select(User).where(User.email==data.email.lower()))
    if not u or not pwd.verify(data.password,u.password_hash): raise HTTPException(401,"Invalid email or password")
    return {"user":user_payload(u),"access_token":token_for(u),"token_type":"bearer"}
@app.get("/api/auth/me")
def me(user=Depends(current_user)): return user
@app.get("/api/doctors")
def doctors(user=Depends(current_user)):
    with SessionLocal() as db: return [doctor_payload(d) for d in db.scalars(select(Doctor).order_by(Doctor.name)).all()]
@app.post("/api/doctors")
def add_doctor(data:DoctorIn,user=Depends(require_roles("Admin","Receptionist"))):
    with SessionLocal() as db:
        d=Doctor(**data.model_dump());db.add(d);db.commit();db.refresh(d);return doctor_payload(d)
@app.patch("/api/doctors/{doctor_id}")
def edit_doctor(doctor_id:int,data:DoctorIn,user=Depends(require_roles("Admin","Receptionist"))):
    with SessionLocal() as db:
        d=db.get(Doctor,doctor_id)
        if not d: raise HTTPException(404,"Doctor not found")
        for k,v in data.model_dump().items(): setattr(d,k,v)
        db.commit();db.refresh(d);return doctor_payload(d)
@app.delete("/api/doctors/{doctor_id}")
def delete_doctor(doctor_id:int,user=Depends(require_roles("Admin"))):
    with SessionLocal() as db:
        d=db.get(Doctor,doctor_id)
        if not d: raise HTTPException(404,"Doctor not found")
        if db.scalar(select(Appointment).where(Appointment.doctor_id==doctor_id,Appointment.status!="Cancelled")): raise HTTPException(409,"Doctor has active appointments")
        db.delete(d);db.commit();return {"deleted":True}
@app.get("/api/patients")
def patients(user=Depends(require_roles("Admin","Receptionist","Doctor"))):
    with SessionLocal() as db:
        return [{"id":p.id,"name":p.name,"phone":p.phone,"email":p.email or "","lastVisit":p.last_visit.isoformat() if p.last_visit else ""} for p in db.scalars(select(Patient).order_by(Patient.name)).all()]
@app.get("/api/appointments")
def appointments(user=Depends(current_user)):
    with SessionLocal() as db:
        rows=db.scalars(select(Appointment).order_by(Appointment.appointment_date.desc(),Appointment.id.desc())).all()
        return [appointment_payload(a,db.get(Doctor,a.doctor_id)) for a in rows]
@app.post("/api/appointments")
def create_appointment(data:AppointmentIn,user=Depends(require_roles("Admin","Receptionist","Patient"))):
    with SessionLocal() as db:
        if not db.get(Doctor,data.doctor_id): raise HTTPException(404,"Doctor not found")
        conflict=db.scalar(select(Appointment).where(Appointment.doctor_id==data.doctor_id,Appointment.appointment_date==data.appointment_date,Appointment.appointment_time==data.appointment_time,Appointment.status!="Cancelled"))
        if conflict: raise HTTPException(409,"This doctor already has an appointment at that time")
        a=Appointment(**data.model_dump(),status="Pending" if user["role"]=="Patient" else "Confirmed")
        db.add(a)
        p=db.scalar(select(Patient).where(Patient.phone==data.phone))
        if p: p.name=data.patient_name;p.last_visit=data.appointment_date
        else: db.add(Patient(name=data.patient_name,phone=data.phone,last_visit=data.appointment_date))
        db.commit();db.refresh(a);return appointment_payload(a,db.get(Doctor,a.doctor_id))
@app.patch("/api/appointments/{appointment_id}/status")
def update_status(appointment_id:int,data:StatusIn,user=Depends(require_roles("Admin","Receptionist","Doctor"))):
    if data.status not in ["Confirmed","Pending","Checked in","Completed","Cancelled"]: raise HTTPException(400,"Invalid status")
    with SessionLocal() as db:
        a=db.get(Appointment,appointment_id)
        if not a: raise HTTPException(404,"Appointment not found")
        a.status=data.status;db.commit();return appointment_payload(a,db.get(Doctor,a.doctor_id))
@app.delete("/api/appointments/{appointment_id}")
def delete_appointment(appointment_id:int,user=Depends(require_roles("Admin","Receptionist"))):
    with SessionLocal() as db:
        a=db.get(Appointment,appointment_id)
        if not a: raise HTTPException(404,"Appointment not found")
        db.delete(a);db.commit();return {"deleted":True}
