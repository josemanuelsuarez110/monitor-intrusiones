-- Consulta SQL Compleja Optimizada para Power BI
-- Objetivo: Determinar la frecuencia de ataques por hora, identificando el origen, nivel de riesgo y la cantidad de puertos a los que intentaron acceder.
-- Carga esta consulta directamente en el importador de SQLite de Power BI.

SELECT 
    -- 1. Normalización del Timestamp a nivel de hora exacta (truncamiento)
    strftime('%Y-%m-%d %H:00:00', timestamp) AS Hora_Corte,
    
    -- 2. Identificadores Base
    ip_origen AS IP_Atacante,
    tipo_ataque AS Tipo_Ataque,
    riesgo AS Nivel_Riesgo,
    
    -- 3. Métricas de Frecuencia y Dispersión
    COUNT(*) AS Frecuencia_Intentos,
    COUNT(DISTINCT puerto_destino) AS Total_Puertos_Escaneados,
    
    -- 4. Extracción adicional: Múltiples puertos indican un escaneo agresivo horizontal, 
    -- un solo puerto con alta frecuencia indica posible ataque de fuerza bruta / escaneo vertical
    CASE 
        WHEN COUNT(DISTINCT puerto_destino) > 10 THEN 'Escaneo Horizontal Amplio'
        WHEN COUNT(*) > 50 AND COUNT(DISTINCT puerto_destino) <= 3 THEN 'Ataque Focalizado Repetitivo'
        ELSE 'Actividad Sospechosa'
    END AS Comportamiento_Detectado
    
FROM 
    Intrusions
GROUP BY 
    Hora_Corte, 
    IP_Atacante, 
    Tipo_Ataque, 
    Nivel_Riesgo
ORDER BY 
    Hora_Corte DESC, 
    Frecuencia_Intentos DESC;
