from datetime import date, datetime
from typing import Optional
import os
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import create_engine, String, Integer, Date, DateTime, Text, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from passlib.context import CryptContext
from jose import jwt, JWTError

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./clinic.db")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, pool_pre_ping=True, connect_args=connect_args)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")
SECRET = os.getenv("JWT_SECRET", "CHANGE_THIS_SECRET_BEFORE_PRODUCTION")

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
class Appointment(Base):
    __tablename__ = "appointments"
    id: Mapped[int] = mapped_column(primary_key=True)
    patient_name: Mapped[str] = mapped_column(String(120))
    phone: Mapped[str] = mapped_column(String(30))
    doctor_id: Mapped[int] = mapped_column(Integer, index=True)
    appointment_date: Mapped[date] = mapped_column(Date)
    appointment_time: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(30), default="Confirmed")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
Base.metadata.create_all(engine)
app = FastAPI(title="Smart Clinic API", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
class RegisterIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(min_length=8)
    role: str = "Patient"
class LoginIn(BaseModel):
    email: EmailStr
    password: str
class DoctorIn(BaseModel):
    name: str
    specialty: str
    fee: int = 500
    experience: str = ""
    available: str = "Mon – Fri"
class AppointmentIn(BaseModel):
    patient_name: str
    phone: str
    doctor_id: int
    appointment_date: date
    appointment_time: str
    reason: str = ""
class StatusIn(BaseModel): status: str

def user_payload(u): return {"id":u.id,"name":u.name,"email":u.email,"role":u.role}
def token_for(u): return jwt.encode({"sub":str(u.id),"role":u.role}, SECRET, algorithm="HS256")
def appointment_payload(a, doctor=None): return {"id":a.id,"patient_name":a.patient_name,"phone":a.phone,"doctor_id":a.doctor_id,"doctor":doctor.name if doctor else None,"specialty":doctor.specialty if doctor else None,"fee":doctor.fee if doctor else 0,"date":a.appointment_date.isoformat(),"time":a.appointment_time,"reason":a.reason,"status":a.status}
@app.get("/api/health")
def health(): return {"status":"ok","service":"smart-clinic-api","database":"configured" if os.getenv("DATABASE_URL") else "local-fallback"}
@app.post("/api/auth/register")
def register(data:RegisterIn):
    if data.role not in ["Patient","Doctor","Receptionist"]: raise HTTPException(400,"Invalid role")
    with SessionLocal() as db:
        if db.scalar(select(User).where(User.email==data.email.lower())): raise HTTPException(409,"Email already registered")
        u=User(name=data.name,email=data.email.lower(),password_hash=pwd.hash(data.password),role=data.role);db.add(u);db.commit();db.refresh(u)
        return {"user":user_payload(u),"access_token":token_for(u),"token_type":"bearer"}
@app.post("/api/auth/login")
def login(data:LoginIn):
    with SessionLocal() as db:
        u=db.scalar(select(User).where(User.email==data.email.lower()))
        if not u or not pwd.verify(data.password,u.password_hash): raise HTTPException(401,"Invalid email or password")
        return {"user":user_payload(u),"access_token":token_for(u),"token_type":"bearer"}
@app.get("/api/doctors")
def doctors():
    with SessionLocal() as db: return [{"id":d.id,"name":d.name,"specialty":d.specialty,"fee":d.fee,"experience":d.experience,"available":d.available} for d in db.scalars(select(Doctor).order_by(Doctor.name)).all()]
@app.post("/api/doctors")
def add_doctor(data:DoctorIn):
    with SessionLocal() as db:
        d=Doctor(**data.model_dump());db.add(d);db.commit();db.refresh(d);return {"id":d.id,"name":d.name,"specialty":d.specialty,"fee":d.fee,"experience":d.experience,"available":d.available}
@app.get("/api/appointments")
def appointments():
    with SessionLocal() as db:
        rows=db.scalars(select(Appointment).order_by(Appointment.appointment_date.desc(),Appointment.id.desc())).all()
        return [appointment_payload(a,db.get(Doctor,a.doctor_id)) for a in rows]
@app.post("/api/appointments")
def create_appointment(data:AppointmentIn):
    with SessionLocal() as db:
        if not db.get(Doctor,data.doctor_id): raise HTTPException(404,"Doctor not found")
        conflict=db.scalar(select(Appointment).where(Appointment.doctor_id==data.doctor_id,Appointment.appointment_date==data.appointment_date,Appointment.appointment_time==data.appointment_time,Appointment.status!="Cancelled"))
        if conflict: raise HTTPException(409,"This doctor already has an appointment at that time")
        a=Appointment(**data.model_dump());db.add(a);db.commit();db.refresh(a);return appointment_payload(a,db.get(Doctor,a.doctor_id))
@app.patch("/api/appointments/{appointment_id}/status")
def update_status(appointment_id:int,data:StatusIn):
    if data.status not in ["Confirmed","Pending","Checked in","Completed","Cancelled"]: raise HTTPException(400,"Invalid status")
    with SessionLocal() as db:
        a=db.get(Appointment,appointment_id)
        if not a: raise HTTPException(404,"Appointment not found")
        a.status=data.status;db.commit();return appointment_payload(a,db.get(Doctor,a.doctor_id))
@app.delete("/api/appointments/{appointment_id}")
def delete_appointment(appointment_id:int):
    with SessionLocal() as db:
        a=db.get(Appointment,appointment_id)
        if not a: raise HTTPException(404,"Appointment not found")
        db.delete(a);db.commit();return {"deleted":True}
