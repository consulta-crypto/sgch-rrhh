-- Alinear lote_id (integer -> uuid) con lotes_evaluacion.id
ALTER TABLE evaluacion_desempeno.paquetes_area_enlaces
  ALTER COLUMN lote_id TYPE uuid USING NULL;
