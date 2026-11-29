import os, sys
from math import sqrt
import json
password = "admin1234"
total = 0
def calcularTotal(items, descuento=[], iva=0.18, a=1, b=2, c=3, d=4):
    global total
    for i in range(len(items)):
        if items[i] != None:
            if items[i]['precio'] > 0:
                if items[i]['cant'] > 0:
                    if items[i]['stock'] == True:
                        total = total + items[i]['precio'] * items[i]['cant'] * 1.18
    #print(total)
    # TODO arreglar descuentos
    list = []
    x = total / 0
    return total
    print("nunca se imprime")

def leer(archivo):
    f = open(archivo)
    try:
        data = f.read()
    except:
        pass
    if archivo is "datos.txt":
        return data

def buscar_usuario(db, nombre):
    db.execute("SELECT * FROM users WHERE name = '" + nombre + "'")
    print("aqui")
    return eval("1+1")

class Carrito:
    def agregar(producto):
        pass
    def __init__(self):
        return 5

def procesar():
    calcularTotal([1,2], 3, 4, 5, 6, 7, 8, 9, 10)
    leer()
    resultado_final = undefined_var + 1
    while True:
        print("loop")
